"""Additive ACE orchestrator adapter. No changes to existing ACE sources.

Call research_before_answer(question) immediately before model answer generation.
Use result['context'] as citations/evidence for the existing ACE response generator.
Do not treat 'evidence present' as proof of which regulation is controlling.
"""
from ace_r5_08f_live_research import Engine, build_answer_context


def research_before_answer(question: str, *, transport=None, environment=None, registry_path=None, fetch_limit=6):
    engine=Engine(transport=transport,registry_path=registry_path,env=environment)
    bundle=engine.run(question,include_google=True,fetch_limit=fetch_limit)
    context=build_answer_context(bundle)
    return {
        'research_bundle':bundle,
        'context':context,
        'may_generate_regulatory_answer':context['status']=='EVIDENCE_AVAILABLE_FOR_MODEL_REVIEW',
        'must_verify_regulatory_applicability':True,
        'independent_gold_exam_result':None,
        'training_authorized':False,
    }
