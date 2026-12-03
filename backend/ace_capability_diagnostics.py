"""ACE R5 C4: read-only capability diagnostics; not an execution registry."""
from __future__ import annotations

def capability_report(env, *, rag_import_verified=False):
    flag=lambda k: env.get(k)=="1"
    controller_flags=flag('ACE_C2_CONTROLLER_ENABLED') and flag('ACE_C2_MODEL_ENABLED')
    has_model=bool(env.get('OPENAI_API_KEY') and env.get('ACE_OPENAI_MODEL'))
    research_flags=flag('ACE_PUBLIC_ASK_ENABLED') and flag('ACE_08F_RESEARCH_ENABLED')
    return {
        'status':'CAPABILITY_DIAGNOSTICS_NO_EXECUTION',
        'tool_executor_enabled':False,
        'available_tools':[],
        'verified_backend_capabilities':[
            {'id':'ace.requirements.local_draft','route':'/api/ace/requirements/draft',
             'status':'BACKEND_ROUTE_IMPLEMENTED_UNVERIFIED_RUNTIME','execution_via_tools_call':False,
             'constraints':'User inputs only; no verified law, persistence, export or approval'},
            {'id':'ace.pricing.user_estimate','route':'/api/ace/pricing/estimate',
             'status':'BACKEND_ROUTE_IMPLEMENTED_UNVERIFIED_RUNTIME','execution_via_tools_call':False,
             'constraints':'User numbers only; 5 percent reserve is an unapproved assumption'},
            {'id':'ace.reference.portal_directory','route':'/api/ace/reference/portals',
             'status':'BACKEND_ROUTE_IMPLEMENTED_UNVERIFIED_RUNTIME','execution_via_tools_call':False,
             'constraints':'Portal links only; not evidence retrieval'}],
        'holds':[
            {'id':'GPT_CONTROLLER','status':'STAGED_FLAGS_ON_RUNTIME_UNVERIFIED' if controller_flags and has_model else 'HOLD',
             'reason_codes':([] if controller_flags and has_model else
                (['FEATURE_FLAGS_DISABLED'] if not controller_flags else [])+
                (['SERVER_MODEL_CREDENTIAL_OR_MODEL_MISSING'] if not has_model else [])),
             'remaining':['shared session state','rate limits and abuse controls','live model acceptance']},
            {'id':'REGULATORY_ANSWERS','status':'RESEARCH_FLAGS_ON_GATES_UNVERIFIED' if research_flags else 'HOLD',
             'reason_codes':[] if research_flags else ['RESEARCH_OR_PUBLIC_ASK_FEATURE_DISABLED'],
             'remaining':['genuine official evidence attestation M05','applicability and citation validation']},
            {'id':'LEGACY_NOTEBOOK_TOOLS','status':'HOLD',
             'reason_codes':['NOTEBOOK_ONLY_IMPLEMENTATIONS','NO_AUTHORIZED_FLASK_EXECUTOR'],
             'remaining':['locate exact implementations','validate input/output contract','authorize per tool','sandbox runtime tests']},
            {'id':'DOCUMENT_WORKFLOWS','status':'HOLD',
             'reason_codes':['NO_QUALIFIED_DOCUMENT_SERVICE_IN_VERIFIED_SOURCE'],
             'remaining':['locate deployed implementation','document-generation acceptance','approval and export gates']},
            {'id':'PRIVATE_RAG','status':'HOLD',
             'reason_codes':['RAG_MODULE_NOT_INCLUDED_IN_SIX_FILE_HANDOFF'] if not rag_import_verified else ['RAG_INTEGRATION_NOT_ATTESTED'],
             'remaining':['inspect original deployed RAG','verify documents and tenancy','evaluate retrieval quality']},
            {'id':'GPU_CHAT','status':'HOLD_UNLESS_DEPLOYMENT_VERIFIED',
             'reason_codes':['GPU_FEATURE_GATED','MODEL_REGISTRY_AND_ARTIFACT_RUNTIME_NOT_VERIFIED'],
             'remaining':['check deployed runtime and installed adapters','M04E model qualification']},
            {'id':'SHARED_SESSIONS','status':'HOLD',
             'reason_codes':['IN_MEMORY_ONLY'],
             'remaining':['shared session store and TTL','multi-worker validation']}
        ],
        'production_qualified':False
    }
