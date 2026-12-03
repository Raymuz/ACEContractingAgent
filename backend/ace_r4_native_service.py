"""ACE R4 guarded CPU inference job API. Off by default; no native load at import."""
from __future__ import annotations
import hmac, json, os, re, secrets, subprocess, sys, tempfile, time
from pathlib import Path
from threading import Lock
from flask import Blueprint, jsonify, request

bp=Blueprint('ace_r4_native_jobs',__name__)
_ROLES={'A_ORIGINAL','B_ORIGINAL','A_CHALLENGER','B_CHALLENGER','SFT_STUDENT'}
_MUTEX=Lock()
_JOBS={}
_WORKER=Path(__file__).with_name('ace_r4_native_worker.py')

def _auth():
    expected=os.environ.get('ACE_INTERNAL_API_TOKEN','')
    header=request.headers.get('Authorization','')
    return bool(expected) and hmac.compare_digest(header,'Bearer '+expected)

def _enabled():
    return os.environ.get('ACE_R4_NATIVE_ENABLED','0')=='1'

def _guard():
    if not _auth():return (jsonify(error='unauthorized'),401)
    if not _enabled():return (jsonify(error='native_serving_not_enabled'),503)
    return None

def _paths_ready(role):
    base=Path(os.environ.get('ACE_R4_BASE_MODEL_DIR',''))
    adapters=Path(os.environ.get('ACE_R4_ADAPTERS_DIR',''))
    target=adapters/role
    return (base.is_dir() and (base/'config.json').is_file() and
            target.is_dir() and (target/'adapter_config.json').is_file() and
            any(target.glob('adapter_model.safetensors')))

@bp.get('/api/ace/native/status')
def status():
    denied=_guard()
    if denied:return denied
    return jsonify(enabled=True,mode='CPU_DISK_OFFLOAD',roles={r:{'files_ready':_paths_ready(r)} for r in sorted(_ROLES)},
                   native_models_loaded=False,notice='Files ready is not an inference PASS')

@bp.post('/api/ace/native/jobs')
def submit():
    denied=_guard()
    if denied:return denied
    data=request.get_json(silent=True) or {}
    role=data.get('role'); prompt=data.get('prompt')
    if role not in _ROLES:return jsonify(error='invalid_role'),400
    if not isinstance(prompt,str) or not (1<=len(prompt.strip())<=4000):return jsonify(error='invalid_prompt'),400
    if not _paths_ready(role):return jsonify(error='model_artifacts_not_provisioned',role=role),503
    max_tokens=data.get('max_new_tokens',1)
    if type(max_tokens) is not int or not 1<=max_tokens<=16:return jsonify(error='invalid_token_count'),400
    with _MUTEX:
        for item in _JOBS.values():
            if item['process'].poll() is None:return jsonify(error='native_worker_busy'),429
        job=secrets.token_hex(12)
        temp=Path(tempfile.mkdtemp(prefix='ace_native_',dir='/tmp'))
        req=temp/'request.json'; result=temp/'result.json'; output=temp/'worker.log'
        req.write_text(json.dumps({'role':role,'prompt':prompt,'max_new_tokens':max_tokens,'result_file':str(result)}))
        env=os.environ.copy();env['CUDA_VISIBLE_DEVICES']='';env['HF_HUB_OFFLINE']='1';env['TRANSFORMERS_OFFLINE']='1'
        env.pop('OPENAI_API_KEY',None)
        with output.open('w') as stream:
            p=subprocess.Popen([sys.executable,'-u',str(_WORKER),str(req)],stdin=subprocess.DEVNULL,
                               stdout=stream,stderr=subprocess.STDOUT,env=env,start_new_session=True)
        _JOBS[job]={'process':p,'temp':temp,'result':result,'started':time.monotonic(),'role':role}
    return jsonify(job_id=job,state='RUNNING',role=role,source='NATIVE_CPU',gpt_used=False),202

@bp.get('/api/ace/native/jobs/<job_id>')
def poll(job_id):
    denied=_guard()
    if denied:return denied
    with _MUTEX:
        item=_JOBS.get(job_id)
        if item is None:return jsonify(error='unknown_or_expired_job'),404
        elapsed=time.monotonic()-item['started']
        max_s=int(os.getenv('ACE_R4_JOB_TIMEOUT_S','900'))
        max_s=min(max(max_s,60),1800)
        proc=item['process']
        if proc.poll() is None and elapsed>max_s:proc.kill()
        code=proc.poll()
        if code is None:return jsonify(state='RUNNING',role=item['role'],elapsed_seconds=round(elapsed,1)),202
        if item['result'].is_file():
            try:result=json.loads(item['result'].read_text())
            except Exception:result={'state':'ERROR','error':'invalid_worker_result'}
        else:result={'state':'ERROR','error':'worker_exited_without_result'}
        result.update(role=item['role'],elapsed_seconds=round(elapsed,1),exit_code=code)
        # Never report a GPT fallback as native inference.
        if code!=0:result['state']='ERROR'
        import shutil
        shutil.rmtree(item['temp'],ignore_errors=True)
        del _JOBS[job_id]
        return jsonify(result),200
