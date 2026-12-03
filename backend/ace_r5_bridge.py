"""R05 optional ACE orchestration: never auto-authorizes private RAG or unqualified models."""
import os
from flask import Blueprint, jsonify, request, current_app
from ace_response_orchestrator import ACEOrchestrator
from ace_r5_rag import ACEEngine

bp = Blueprint("ace_r5_intelligence", __name__)
engine = ACEEngine()  # No documents/tenant authentication bootstrapped.

def enabled(key):
    return os.getenv(key, "0") == "1"

@bp.get("/api/ace/readiness")
def readiness():
    return jsonify(orchestrator_code_present=True, rag_code_present=True,
        actual_rag_sources_connected=False, private_rag_enabled=False,
        models_loaded=False, distillation_qualified=False,
        research_enabled=enabled("ACE_08F_RESEARCH_ENABLED"),
        public_ask_enabled=enabled("ACE_PUBLIC_ASK_ENABLED"),
        production_qualified=False)

@bp.post("/api/ace/ask")
def ask():
    """Official evidence-first regulatory drafting, with GPT and citation gate.

    The existing 08F research code alone chooses the official source evidence.
    A GPT draft is never described as a verified legal applicability decision.
    """
    if not enabled("ACE_PUBLIC_ASK_ENABLED") or not enabled("ACE_08F_RESEARCH_ENABLED"):
        return jsonify(status="HOLD_INTEGRATION_NOT_APPROVED",
            detail="Official evidence research has not been enabled."),503
    body=request.get_json(silent=True)
    if not isinstance(body,dict) or set(body)!={'question'} or not isinstance(body['question'],str):
        return jsonify(status="INVALID_REQUEST",executed=False),400
    question=body['question'].strip()
    if not 1<=len(question)<=3500:
        return jsonify(status="INVALID_REQUEST",executed=False),400
    from ace_response_orchestrator import ACEOrchestrator, CallableModelAdapter
    from ace_unified_controller import OpenAIResponsesAdapter
    adapter=OpenAIResponsesAdapter()
    # Existing generation function accepts message objects; it uses the same
    # server-side API secret as the already-qualified public controller.
    def generate_evidence_draft(prompt):
        return adapter.generate([{'role':'user','content':prompt}])
    model=CallableModelAdapter(generate_evidence_draft) if (
        os.getenv('OPENAI_API_KEY') and os.getenv('ACE_OPENAI_MODEL')) else None
    result=ACEOrchestrator(model=model,rag=None).ask(question)
    payload=result.to_dict()
    payload['official_applicability_certified']=False
    payload['private_rag_connected']=False
    payload['trained_native_model_invoked']=False
    payload['response_is_legal_advice']=False
    http=200
    if result.status in {'RESEARCH_UNAVAILABLE','MODEL_UNAVAILABLE'}:http=503
    elif result.status=='INVALID_REQUEST':http=400
    return jsonify(payload),http


# C2 isolated controller bridge. CLOSED unless both operator flags are enabled.
# Does not call the legacy contracting tool registry or make regulatory claims.
# An in-memory session store is deliberately not qualified for multi-worker release.
from ace_unified_controller import UnifiedController, OpenAIResponsesAdapter, ControllerHold
from collections import deque
import threading, time
_ace_paid_call_lock=threading.Lock()
_ace_paid_call_times=deque()

def ace_allow_paid_call():
    """One-backend-worker global conservative request budget, independent of spoofable IP headers."""
    with _ace_paid_call_lock:
        now=time.monotonic()
        while _ace_paid_call_times and now-_ace_paid_call_times[0]>60:
            _ace_paid_call_times.popleft()
        maximum=max(1,min(int(os.getenv('ACE_MAX_GPT_REQUESTS_PER_MINUTE','12')),60))
        if len(_ace_paid_call_times)>=maximum:return False
        _ace_paid_call_times.append(now)
        return True

_c2_controller = UnifiedController(adapter=OpenAIResponsesAdapter())

@bp.post("/api/ace/controller")
def ace_c2_controller():
    if not (enabled("ACE_C2_CONTROLLER_ENABLED") and enabled("ACE_C2_MODEL_ENABLED")):
        return jsonify(status="HOLD_C2_CONTROLLER_DISABLED", executed=False,
                       production_qualified=False),503
    # This is a staging interface only: durable/shared session storage,
    # public request throttling, abuse controls and live API review remain HOLD.
    payload=request.get_json(silent=True)
    if not isinstance(payload,dict):
        return jsonify(status="INVALID_REQUEST",executed=False),400
    if set(payload)-{'action','session_id','question'}:
        return jsonify(status="INVALID_REQUEST",executed=False),400
    action=payload.get('action')
    if action=='new' and set(payload)=={'action'}:
        try: new_id=_c2_controller.sessions.new()
        except Exception: return jsonify(status="SESSION_CAPACITY_EXCEEDED",executed=False),429
        return jsonify(status="SESSION_CREATED",session_id=new_id,
                       production_qualified=False),200
    session_id=payload.get('session_id')
    if not isinstance(session_id,str) or not 20<=len(session_id)<=100:
        return jsonify(status="INVALID_REQUEST",executed=False),400
    if action=='clear' and set(payload)=={'action','session_id'}:
        try: _c2_controller.sessions.get(session_id)
        except Exception: return jsonify(status="UNKNOWN_OR_EXPIRED_SESSION",executed=False),404
        _c2_controller.sessions.clear(session_id)
        return jsonify(status="SESSION_CLEARED",executed=False),200
    if action=='respond' and set(payload)=={'action','session_id','question'}:
        question=payload.get('question')
        if not isinstance(question,str) or not 1<=len(question.strip())<=4000:
            return jsonify(status="INVALID_REQUEST",executed=False),400
        # Regulatory evidence holds and invalid sessions do not consume paid API requests.
        # Model invocation remains inside the original controller.
        import re as _re
        if _re.search(r'\b(far|dfars|regulation|clause|statute|deviation|compliance)\b',question,_re.I):
            pass
        elif not ace_allow_paid_call():
            return jsonify(status='GPT_REQUEST_BUDGET_EXCEEDED',executed=False),429
        # Keep the original evidence-first contract across follow-up turns.
        # The server retains only the prior user regulatory question, not a
        # previous model answer or client-supplied evidence/citations.
        import re as _ace_re
        try:
            _ace_session=_c2_controller.sessions.get(session_id)
        except ControllerHold:
            return jsonify(status='UNKNOWN_OR_EXPIRED_SESSION',executed=False),404
        _ace_prior=getattr(_ace_session, '_ace_regulatory_question', '')
        _ace_new_topic=question.lower().startswith(('new topic:', 'switch topic:', 'unrelated:'))
        if _ace_new_topic:
            _ace_session._ace_regulatory_question=''
            _ace_prior=''
        _ace_explicit=bool(_ace_re.search(
            r'\b(far|dfars|regulation|regulatory|clause|statute|deviation|compliance)\b',
            question,_ace_re.I))
        # Conservative treatment: short follow-ups to regulatory questions
        # stay in the official-evidence route unless user explicitly switches.
        _ace_followup=bool(_ace_prior and not _ace_new_topic
                           and not _ace_explicit and len(question)<=240)
        if _ace_explicit or _ace_followup:
            _ace_research_question=(
                ('Original regulatory question: '+_ace_prior[:900]+
                 '\nFollow-up requiring independent official evidence: '+question)
                if _ace_followup else question)
            try: _c2_controller.sessions.get(session_id)
            except Exception:
                return jsonify(status='UNKNOWN_OR_EXPIRED_SESSION',executed=False),404
            if not (enabled('ACE_PUBLIC_ASK_ENABLED') and enabled('ACE_08F_RESEARCH_ENABLED')):
                return jsonify(status='HOLD_OFFICIAL_RESEARCH_DISABLED',executed=False),503
            if not ace_allow_paid_call():
                return jsonify(status='GPT_REQUEST_BUDGET_EXCEEDED',executed=False),429
            # Call the EXISTING research endpoint implementation directly, not
            # a second source engine, client-controlled tool, or network proxy.
            with current_app.test_request_context('/api/ace/ask',method='POST',
                                                  json={'question':_ace_research_question}):
                researched=ask()
            if isinstance(researched,tuple):
                research_body,research_code=researched[:2]
            else: research_body,research_code=researched,200
            draft=research_body.get_json(silent=True) if hasattr(research_body,'get_json') else {}
            if not isinstance(draft,dict):
                return jsonify(status='RESEARCH_RESPONSE_INVALID',executed=False),502
            # No held or uncited regulatory content enters the conversation history.
            # Avoid claiming final legal applicability or native-model execution.
            # Retain continuity only when the *real* evidence/citation gate
            # returns a cited draft; withheld evidence never enters context.
            if (research_code==200 and draft.get('status')=='DRAFT_REQUIRES_APPLICABILITY_REVIEW'
                and draft.get('citations') and draft.get('model_invoked') is True):
                _ace_session._ace_regulatory_question=_ace_research_question[:900]
            draft['controller_route']='OFFICIAL_EVIDENCE_FIRST'
            draft['regulatory_followup']=bool(_ace_followup)
            draft['executed']=False
            draft['production_qualified']=False
            return jsonify(draft),research_code
        answer=_c2_controller.respond(session_id,question)
        code=200
        if answer['status'] in {'MODEL_NOT_CONFIGURED','MODEL_UNAVAILABLE','EMPTY_MODEL_RESPONSE'}: code=503
        elif answer['status']=='UNKNOWN_OR_EXPIRED_SESSION':code=404
        elif answer['status']=='INVALID_REQUEST':code=400
        return jsonify(answer),code
    return jsonify(status="INVALID_REQUEST",executed=False),400


@bp.get("/api/ace/tools/status")
def tool_status():
    # Accurate diagnostics: distinguish three working backend routes from
    # the still-disabled generic tool execution registry.
    from ace_capability_diagnostics import capability_report
    summary=capability_report(os.environ, rag_import_verified=False)
    summary['authorized_public_tools']=[
        {'id':'ace.requirements.local_draft','kind':'USER_INPUT_DRAFT_ONLY'},
        {'id':'ace.pricing.user_estimate','kind':'USER_INPUT_UNVERIFIED_ESTIMATE'},
        {'id':'ace.reference.portal_directory','kind':'STATIC_DIRECTORY_NOT_RESEARCH'},
    ]
    summary['tool_executor_enabled']=False  # Generic legacy tools remain blocked.
    summary['qualified_generic_tool_count']=0
    return jsonify(summary),200


@bp.post("/api/ace/tools/call")
def tool_call():
    """Explicit safe calls to three existing public ACE Flask business handlers.
    Not a generic notebook tool executor, research service, or approval system.
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) != {'tool_id', 'arguments'}:
        return jsonify(status='INVALID_REQUEST',executed=False),400
    tool_id, arguments=data.get('tool_id'),data.get('arguments')
    if not isinstance(tool_id,str) or not isinstance(arguments,dict):
        return jsonify(status='INVALID_REQUEST',executed=False),400
    # Bound JSON payload size, independent of frontend maximum request size.
    import json as _json
    try:
        raw=_json.dumps(arguments,ensure_ascii=False,allow_nan=False)
    except (TypeError,ValueError,OverflowError):
        return jsonify(status='INVALID_REQUEST',executed=False),400
    if len(raw.encode('utf-8')) > 20000:
        return jsonify(status='INVALID_REQUEST',executed=False),413
    handlers={
        'ace.requirements.local_draft':('POST','/api/ace/requirements/draft',ace_requirements_draft),
        'ace.pricing.user_estimate':('POST','/api/ace/pricing/estimate',ace_pricing_estimate),
        'ace.reference.portal_directory':('GET','/api/ace/reference/portals',ace_reference_portals),
    }
    if tool_id not in handlers:
        return jsonify(status='TOOL_NOT_AUTHORIZED',executed=False),403
    method,path,handler=handlers[tool_id]
    if method=='GET' and arguments:
        return jsonify(status='INVALID_REQUEST',executed=False),400
    # Original route's synchronous handler runs against the same validated
    # user-supplied JSON. No external HTTP recursion, arbitrary code, or writes.
    with current_app.test_request_context(path,method=method,
            json=arguments if method=='POST' else None):
        response=handler()
    if isinstance(response,tuple):
        body,code=response[:2]
    else:
        body,code=response,200
    data=body.get_json(silent=True) if hasattr(body,'get_json') else None
    if not isinstance(data,dict):
        return jsonify(status='TOOL_RESPONSE_INVALID',executed=False),502
    return jsonify(tool_id=tool_id,executed=(code==200),
        result=data,original_http_status=code,
        regulatory_sources_verified=False,
        side_effects_performed=False),code

# ACE R09E1 — user-supplied inputs only; no regulatory or pricing validation claimed.
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

@bp.post("/api/ace/requirements/draft")
def ace_requirements_draft():
    payload=request.get_json(silent=True)
    if not isinstance(payload,dict):
        return jsonify(status="INVALID_REQUEST", detail="JSON object required"),400
    kind=payload.get("type")
    scope=payload.get("scope")
    aql=payload.get("aql")
    if not all(isinstance(x,str) for x in (kind,scope,aql)):
        return jsonify(status="INVALID_REQUEST",detail="Text inputs required"),400
    kind,scope,aql=(x.strip() for x in (kind,scope,aql))
    if not (1<=len(kind)<=100 and 1<=len(scope)<=12000 and 1<=len(aql)<=2000):
        return jsonify(status="INVALID_REQUEST",detail="Required input missing or too long"),400
    draft=("LOCAL WORKING DRAFT — NOT A FINAL CONTRACT DOCUMENT\n"
           "Not saved, source-verified, approved, or exported.\n\n"
           "Document type: "+kind+"\n\n"
           "1. SCOPE PROVIDED BY USER\n"+scope+"\n\n"
           "2. PERFORMANCE CRITERIA PROVIDED BY USER\n"+aql+"\n\n"
           "3. REVIEW REQUIRED\nValidate applicable FAR/DFARS provisions, "
           "contract requirements, surveillance approach and approval authorities before use.")
    return jsonify(status="LOCAL_DRAFT_ONLY", draft=draft,
        persisted=False, exported=False, approved=False,
        regulatory_sources_verified=False),200

@bp.post("/api/ace/pricing/estimate")
def ace_pricing_estimate():
    payload=request.get_json(silent=True)
    if not isinstance(payload,dict):
        return jsonify(status="INVALID_REQUEST",detail="JSON object required"),400
    try:
        def number(key):
            raw=payload.get(key)
            if isinstance(raw,bool) or raw is None or str(raw).strip()=="":
                raise ValueError(key)
            d=Decimal(str(raw))
            if not d.is_finite() or d<0 or d>Decimal('1000000000'):
                raise ValueError(key)
            return d
        hours=number('hours'); rate=number('rate'); odc=number('odc')
        # Existing UI assumption preserved and disclosed; not an approved cost model.
        reserve_rate=Decimal('0.05')
        labor=hours*rate
        reserve=(labor+odc)*reserve_rate
        total=labor+odc+reserve
        if total>Decimal('1000000000000000000'): raise ValueError('total')
    except (InvalidOperation, ValueError, OverflowError, TypeError):
        return jsonify(status="INVALID_REQUEST",detail="Valid nonnegative numeric values required"),400
    money=lambda d:str(d.quantize(Decimal('0.01'),rounding=ROUND_HALF_UP))
    return jsonify(status="CALCULATED_UNVERIFIED_ESTIMATE", labor=money(labor),
        odc=money(odc), reserve=money(reserve), total=money(total),
        reserve_rate_percent="5", reserve_rate_assumption_unapproved=True,
        fair_and_reasonable_determination=False, persisted=False,
        approved=False, regulatory_sources_verified=False),200


# R09E2A — public-reference portal status, not evidence retrieval or agency authorization.
@bp.get("/api/ace/workspace/status")
def ace_workspace_status():
    runtime = current_app.extensions.get('ace_r5_backend_runtime')
    if not isinstance(runtime, dict) or not callable(runtime.get('registry')) or 'cache' not in runtime:
        return jsonify(status='HOLD_BACKEND_CONTEXT_UNAVAILABLE', acquisition_records_connected=False), 503
    registry = runtime['registry']
    cache = runtime['cache']
    try:
        m = registry()
        count = len(m["models"]) if m else 0
    except Exception:
        count = 0
    return jsonify(
        status="LIVE_BACKEND_STATUS_NOT_BUSINESS_RECORDS",
        acquisition_project_count=None, approvals_pending_count=None,
        acquisition_records_connected=False, procurement_actions_verified=False,
        registered_model_roles=count, model_inference_loaded=bool(cache),
        rag_sources_connected=False, tool_execution_enabled=False,
        teacher_distillation_qualified=False,
        source_freshness_verified=False, 
        message="No authoritative acquisition database or approval queue is connected."), 200

@bp.get("/api/ace/reference/portals")
def ace_reference_portals():
    return jsonify(
        status="OFFICIAL_PORTAL_DIRECTORY_NOT_LIVE_RESEARCH",
        retrieval_performed=False, current_regulatory_text_verified=False,
        effective_date_verified=False, citations_verified=False,
        portals=[
            {"label":"FAR (Acquisition.gov)","url":"https://www.acquisition.gov/browse/index/far"},
            {"label":"DFARS (Acquisition.gov)","url":"https://www.acquisition.gov/dfars"},
            {"label":"SAM.gov", "url":"https://sam.gov/"}
        ],
        message="Reference navigation only. No market research or current applicability determination was performed."), 200
