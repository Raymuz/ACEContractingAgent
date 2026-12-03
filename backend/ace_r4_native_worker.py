"""Isolated genuine Qwen3-4B + LoRA CPU worker. Never calls GPT."""
from __future__ import annotations
import json, os, sys, traceback
from pathlib import Path
os.environ['CUDA_VISIBLE_DEVICES']=''
os.environ['HF_HUB_OFFLINE']='1'
os.environ['TRANSFORMERS_OFFLINE']='1'
os.environ['TOKENIZERS_PARALLELISM']='false'

def main():
    request_path=Path(sys.argv[1]);req=json.loads(request_path.read_text())
    out=Path(req['result_file'])
    try:
        import torch
        from transformers import AutoTokenizer, AutoModelForCausalLM
        from peft import PeftModel
        role=req['role']
        base=Path(os.environ['ACE_R4_BASE_MODEL_DIR'])
        adapter=Path(os.environ['ACE_R4_ADAPTERS_DIR'])/role
        offload=request_path.parent/'offload';offload.mkdir()
        cpu=float(os.environ.get('ACE_R4_OFFLOAD_CPU_GIB','5.5'))
        if not 4.0<=cpu<=6.5:raise ValueError('CPU budget outside qualified band')
        torch.set_num_threads(2)
        tokenizer=AutoTokenizer.from_pretrained(str(base),local_files_only=True,trust_remote_code=False)
        kwargs={'local_files_only':True,'trust_remote_code':False,'low_cpu_mem_usage':True,
                'device_map':'auto','max_memory':{'cpu':f'{cpu}GiB'},
                'offload_folder':str(offload),'offload_state_dict':True,'attn_implementation':'eager'}
        try:model=AutoModelForCausalLM.from_pretrained(str(base),dtype=torch.float16,**kwargs)
        except TypeError as e:
            if 'dtype' not in str(e):raise
            model=AutoModelForCausalLM.from_pretrained(str(base),torch_dtype=torch.float16,**kwargs)
        placements={str(v) for v in getattr(model,'hf_device_map',{}).values()}
        if any('cuda' in v or 'mps' in v for v in placements):raise RuntimeError('Non-CPU placement prohibited')
        model=PeftModel.from_pretrained(model,str(adapter),is_trainable=False,local_files_only=True,max_memory={'cpu':f'{cpu}GiB'},offload_folder=str(offload))
        model.eval()
        inputs=tokenizer(req['prompt'],return_tensors='pt')
        with torch.inference_mode():
            generated=model.generate(**inputs,max_new_tokens=req['max_new_tokens'],do_sample=False,
                                     pad_token_id=tokenizer.eos_token_id)
        count=int(generated.shape[-1]-inputs['input_ids'].shape[-1])
        if count<=0:raise RuntimeError('No native tokens generated')
        text=tokenizer.decode(generated[0][inputs['input_ids'].shape[-1]:],skip_special_tokens=True)
        out.write_text(json.dumps({'state':'PASS','native_model_executed':True,'adapter_loaded':True,
                                   'generated_tokens':count,'placements':sorted(placements),'response':text,
                                   'source':'NATIVE_CPU','gpt_used':False}))
    except Exception as e:
        out.write_text(json.dumps({'state':'ERROR','native_model_executed':False,
                                   'error_type':type(e).__name__,'error':str(e)[:350]}))
        raise
if __name__=='__main__':main()
