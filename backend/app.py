"""ACE R5 Flask model API. Metadata and health work without GPU.
All five PEFT adapters remain external and immutable; loaded only on demand.
"""
import os, json, threading, hashlib, gc
from pathlib import Path
from flask import Flask, jsonify, request

ROOT = Path(__file__).resolve().parent
REGISTRY_PATH = Path(os.environ.get('ACE_MODEL_REGISTRY', str(ROOT/'MODEL_REGISTRY.json')))
app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 64 * 1024
_LOCK = threading.Lock()
_CACHE = {}

def registry():
    if not REGISTRY_PATH.is_file():
        return None
    data = json.loads(REGISTRY_PATH.read_text(encoding='utf-8'))
    if set(data.get('models', {})) != {'A_ORIGINAL','B_ORIGINAL','A_CHALLENGER','B_CHALLENGER','SFT_STUDENT'}:
        raise ValueError('Registry must have exactly the five saved ACE model roles')
    return data

def digest(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''):
            h.update(block)
    return h.hexdigest()

def api_auth():
    token=os.environ.get('ACE_INTERNAL_API_TOKEN', '')
    if not token:
        return bool(os.environ.get('ACE_DEV_MODE')=='1')
    import hmac
    header=request.headers.get('Authorization','')
    return hmac.compare_digest(header, 'Bearer '+token)

from ace_r5_bridge import bp as ace_r5_intelligence_bp
app.register_blueprint(ace_r5_intelligence_bp)
# ACE R4: native CPU job API; feature flag defaults off.
from ace_r4_native_service import bp as ace_r4_native_bp
app.register_blueprint(ace_r4_native_bp)
app.extensions['ace_r5_backend_runtime'] = {'registry': registry, 'cache': _CACHE}

@app.before_request
def guard():
    if request.path == '/healthz': return None
    if not api_auth(): return jsonify(error='Unauthorized'),401

@app.get('/healthz')
def health():
    try:r=registry()
    except Exception:r=None
    return jsonify(ok=True,registry_present=bool(r),models_registered=len(r['models']) if r else 0,model_runtime_loaded=bool(_CACHE),deployment_qualified=False)

@app.get('/api/models')
def models():
    r=registry()
    if not r:return jsonify(error='Model registry not mounted'),503
    return jsonify(release_status=r.get('release_status','UNKNOWN'),models=[{'role':key,'type':m.get('type','PEFT'),'production_qualified':False,'weights_sha256':m.get('weights_sha256','')} for key,m in r['models'].items()])

@app.get('/api/references')
def refs():
    return jsonify(sources=[{'label':'FAR','url':'https://www.acquisition.gov/browse/index/far'},{'label':'DFARS','url':'https://www.acquisition.gov/dfars'},{'label':'SAM.gov','url':'https://sam.gov/'}],note='Reference portals only, not live-verified citations')

@app.get('/api/documents/status')
def docs():
    return jsonify(status='NOT_INTEGRATED',message='ACE document tool workflows will be added as independently tested upgrades')

def generate(role, prompt, max_tokens, r):
    """One quantized base model; lazy-load each immutable LoRA once."""
    import torch
    from transformers import AutoTokenizer, AutoModelForCausalLM, BitsAndBytesConfig
    from peft import PeftModel
    if not torch.cuda.is_available():
        raise RuntimeError('GPU_REQUIRED')
    base=Path(os.environ.get('ACE_BASE_MODEL_PATH',''))
    adapters=Path(os.environ.get('ACE_ADAPTERS_ROOT',''))
    if not base.is_dir() or not adapters.is_dir():
        raise RuntimeError('GPU_ARTIFACTS_UNMOUNTED')
    config=base/'config.json'
    if not config.is_file():
        raise RuntimeError('BASE_CONFIG_MISSING')
    with _LOCK:
        if 'model' not in _CACHE:
            tok=AutoTokenizer.from_pretrained(str(base), local_files_only=True, trust_remote_code=False)
            if tok.pad_token_id is None:
                tok.pad_token=tok.eos_token
            quant=BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_compute_dtype=torch.float16)
            foundation=AutoModelForCausalLM.from_pretrained(
                str(base), local_files_only=True, trust_remote_code=False,
                device_map='auto', quantization_config=quant)
            _CACHE.update(tokenizer=tok, model=foundation, adapters=set())
        tok=_CACHE['tokenizer']
        model=_CACHE['model']
        adapter_path=adapters/role
        weights=adapter_path/'adapter_model.safetensors'
        config_path=adapter_path/'adapter_config.json'
        if not weights.is_file() or not config_path.is_file():
            raise RuntimeError('ADAPTER_FILES_MISSING')
        if digest(weights)!=r['models'][role]['weights_sha256']:
            raise RuntimeError('ADAPTER_WEIGHT_SHA_MISMATCH')
        if role not in _CACHE['adapters']:
            if not _CACHE['adapters']:
                model=PeftModel.from_pretrained(model,str(adapter_path),adapter_name=role,is_trainable=False)
            else:
                model.load_adapter(str(adapter_path),adapter_name=role,is_trainable=False)
            model.eval()
            _CACHE['model']=model
            _CACHE['adapters'].add(role)
        model.set_adapter(role)
        msgs=[
            {'role':'system','content':'You are ACE, a federal acquisition drafting assistant. Do not invent citations. Flag unsupported advice and do not represent output as an approved contracting decision.'},
            {'role':'user','content':prompt}
        ]
        enc=tok.apply_chat_template(msgs,tokenize=True,add_generation_prompt=True,return_tensors='pt')
        ids=enc.get('input_ids') if hasattr(enc,'get') else enc
        if not hasattr(ids,'ndim'):
            ids=torch.as_tensor(ids,dtype=torch.long)
        if ids.ndim==1:ids=ids.unsqueeze(0)
        if ids.ndim!=2 or not ids.size(1):
            raise RuntimeError('INVALID_TOKEN_SHAPE')
        # embedding device is reliable when the model has a quantized device map
        ids=ids.to(model.get_input_embeddings().weight.device)
        with torch.inference_mode():
            output=model.generate(input_ids=ids,max_new_tokens=max_tokens,do_sample=False,pad_token_id=tok.eos_token_id)
        return tok.decode(output[0,ids.size(1):],skip_special_tokens=True).strip()

@app.post('/api/chat')
def chat():
    r=registry()
    if not r:return jsonify(detail='Registry missing'),503
    data=request.get_json(silent=True)
    if not isinstance(data,dict):return jsonify(detail='JSON body required'),400
    role=data.get('model','SFT_STUDENT');question=data.get('question','');tokens=data.get('max_new_tokens',256)
    if role not in r['models']:return jsonify(detail='Unknown model role'),400
    if not isinstance(question,str) or not 1<=len(question.strip())<=4000:return jsonify(detail='Question must be 1–4000 characters'),400
    if type(tokens) is not int or not 16<=tokens<=512:return jsonify(detail='max_new_tokens outside 16–512'),400
    try:answer=generate(role,question,tokens,r)
    except Exception as exc:
        # No traceback, source text or secret leakage to callers.
        app.logger.exception('ACE model request failed')
        return jsonify(detail='Model runtime unavailable; consult server logs. No response fabricated.'),503
    if not answer:return jsonify(detail='Model returned no response'),503
    return jsonify(model=role,response=answer,citation_status='NOT_VERIFIED_REQUIRES_SOURCE_LOOKUP',production_qualified=False)

if __name__=='__main__':
    app.run(host='0.0.0.0',port=int(os.environ.get('PORT','7861')))
