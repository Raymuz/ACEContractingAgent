"""ACE original 16-tab UI served by Flask; forwards allowlisted API paths to backend."""
import os
import requests
from pathlib import Path
from flask import Flask, request, Response, jsonify, send_file
app=Flask(__name__)
app.config['MAX_CONTENT_LENGTH']=64*1024
ROOT=Path(__file__).resolve().parent
BACKEND=os.environ.get('ACE_BACKEND_URL','http://backend:7861').rstrip('/')
ALLOWED={'/api/models','/api/references','/api/documents/status','/api/chat','/api/ace/readiness','/api/ace/ask','/api/ace/tools/status','/api/ace/tools/call','/api/ace/requirements/draft','/api/ace/pricing/estimate','/api/ace/workspace/status','/api/ace/reference/portals','/api/ace/controller'}

@app.get('/healthz')
def health():return jsonify(ok=True,ui='EXISTING_16_TAB',backend_connected='NOT_TESTED_BY_HEALTH',deployment_qualified=False)

@app.get('/')
def homepage():return send_file(ROOT/'index.html')

@app.route('/api/<path:route>',methods=['GET','POST'])
def proxy(route):
    path='/api/'+route
    if path=='/api/chat' and os.environ.get('ACE_GPU_CHAT_ENABLED')!='1':return jsonify(detail='GPU chat gated'),503
    if path not in ALLOWED:return jsonify(detail='Unsupported ACE API path'),404
    method='POST' if path in {'/api/chat','/api/ace/ask','/api/ace/tools/call','/api/ace/requirements/draft','/api/ace/pricing/estimate','/api/ace/controller'} else 'GET'
    if request.method!=method:return jsonify(detail='Method not permitted'),405
    headers={'Authorization':'Bearer '+os.environ.get('ACE_INTERNAL_API_TOKEN','')}
    if method=='POST':headers['Content-Type']='application/json'
    try:
        response=requests.request(method,BACKEND+path,headers=headers,data=request.get_data() if method=='POST' else None,timeout=(5,120))
    except requests.RequestException:
        return jsonify(detail='Backend unavailable'),503
    return Response(response.content,status=response.status_code,content_type=response.headers.get('Content-Type','application/json'))

if __name__=='__main__':app.run(host='0.0.0.0',port=int(os.environ.get('PORT','7860')))
