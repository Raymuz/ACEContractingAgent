#!/usr/bin/env python3
"""ACE R5 08F: federated federal acquisition research, read-only, fail-closed.

No model training, no source approval mutation, no autonomous regulatory updates.
Python 3.10+. Core uses only Python standard library. Optional google-auth
for Agent Search and optional API credentials for Google legacy / SAM / GovInfo.
"""
from __future__ import annotations
import argparse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from html import unescape
from html.parser import HTMLParser
import hashlib, json, os, re, sys, time
from pathlib import Path
from typing import Optional
from urllib.parse import urlencode, urljoin, urlsplit, urlunsplit, quote
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError

VERSION = '08F.1.0'
MAX_BYTES = 1_800_000
MAX_RESULTS = 35
USER_AGENT = 'ACE-R5-08F-EvidenceResearch/1.0 (research; official-source access)'
CORE_HOSTS = {
    'acquisition.gov', 'ecfr.gov', 'federalregister.gov', 'govinfo.gov',
    'sam.gov', 'usa.gov', 'usaspending.gov', 'congress.gov', 'uscode.house.gov',
    'regulations.gov', 'gsa.gov', 'defense.gov', 'gao.gov', 'justice.gov',
    'whitehouse.gov', 'omb.gov', 'sba.gov', 'dodig.mil', 'va.gov', 'nasa.gov',
    'energy.gov', 'dhs.gov', 'treasury.gov', 'commerce.gov', 'agriculture.gov',
    'dol.gov', 'state.gov', 'hhs.gov', 'hud.gov', 'doi.gov', 'dot.gov', 'epa.gov',
    'opm.gov', 'nsf.gov', 'nrc.gov', 'ed.gov', 'usaid.gov', 'archives.gov',
    'api.sam.gov', 'api.usaspending.gov', 'api.regulations.gov',
    'www.googleapis.com', 'discoveryengine.googleapis.com',
}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def json_hash(data) -> str:
    return sha256(json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode())


def normalize_url(url: str) -> str:
    if not isinstance(url, str):
        raise ValueError('URL must be a string')
    p = urlsplit(url.strip())
    if p.scheme != 'https' or not p.hostname or p.username or p.password or p.port not in (None, 443):
        raise ValueError('Only HTTPS public source URLs allowed')
    host = p.hostname.lower().rstrip('.')
    if host not in CORE_HOSTS and not any(host.endswith('.' + h) for h in CORE_HOSTS if h not in {'www.googleapis.com','discoveryengine.googleapis.com'}):
        raise ValueError('Unapproved host: ' + host)
    return urlunsplit(('https', p.netloc.lower(), p.path or '/', p.query, ''))


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('Redirect disabled; source location requires explicit revalidation')


class Transport:
    """Explicitly bounded HTTPS. External search results are untrusted URLs."""
    def __init__(self, timeout=10, max_bytes=MAX_BYTES):
        self.timeout = timeout
        self.max_bytes = max_bytes
        self._opener = build_opener(_NoRedirect())
    def get(self, url, headers=None, redirects=0):
        url = normalize_url(url)
        req = Request(url, headers={'User-Agent': USER_AGENT, 'Accept': 'text/html,application/json,text/plain', **(headers or {})})
        # urllib opens via system proxies in some environments; caller should use a trusted execution environment.
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                status = resp.status
                ct = resp.headers.get('Content-Type', '').lower()
                raw = resp.read(self.max_bytes + 1)
                if len(raw) > self.max_bytes:
                    raise ValueError('Source exceeds size budget')
                if not any(t in ct for t in ('text/', 'json', 'xml')):
                    raise ValueError('Unsupported content type: ' + ct)
                return {'status': status, 'content_type': ct, 'text': raw.decode('utf-8', errors='replace'), 'url': resp.geturl()}
        except HTTPError as e:
            if e.code in (301,302,303,307,308):
                target = e.headers.get('Location', '')
                if not target:
                    raise ValueError('HTTP redirect without Location')
                if redirects >= 2:
                    raise ValueError('Too many redirects')
                nxt = normalize_url(urljoin(url, target))
                # Redirect only once and only to approved hosts; do not forward Authorization.
                if headers and 'Authorization' in headers:
                    raise ValueError('Authenticated request redirect denied')
                return self.get(nxt, redirects=redirects+1)
            raise
    def post_json(self, url, payload, headers=None):
        url = normalize_url(url)
        data = json.dumps(payload).encode('utf-8')
        h = {'User-Agent': USER_AGENT,'Content-Type':'application/json', 'Accept':'application/json', **(headers or {})}
        req = Request(url, data=data, headers=h, method='POST')
        with self._opener.open(req, timeout=self.timeout) as resp:
            ct = resp.headers.get('Content-Type','').lower()
            raw = resp.read(self.max_bytes+1)
            if len(raw)>self.max_bytes or 'json' not in ct:
                raise ValueError('Unexpected API response')
            return json.loads(raw.decode('utf-8'))


class HTMLText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.bits = []
        self.skip = 0
    def handle_starttag(self, tag, attrs):
        if tag in ('script','style','nav','footer','noscript','svg'):
            self.skip += 1
        elif tag in ('p','li','h1','h2','h3','h4','section','br','tr','td') and not self.skip:
            self.bits.append('\n')
    def handle_endtag(self, tag):
        if tag in ('script','style','nav','footer','noscript','svg') and self.skip:
            self.skip -= 1
        elif tag in ('p','li','h1','h2','h3','h4','section','tr') and not self.skip:
            self.bits.append('\n')
    def handle_data(self, data):
        if not self.skip:
            self.bits.append(data)


def strip_markup(html):
    p = HTMLText()
    p.feed(html[:MAX_BYTES])
    text = unescape(''.join(p.bits))
    return re.sub(r'[ \t]+', ' ', re.sub(r'\n{3,}', '\n\n', text)).strip()


def load_registry(path=None):
    path = Path(path) if path else Path(__file__).with_name('source_registry.json')
    if not path.exists():
        raise FileNotFoundError(f'Missing source registry: {path}')
    rows = json.loads(path.read_text('utf-8'))
    if not isinstance(rows,list) or len(rows)<25:
        raise ValueError('Source registry incomplete')
    for row in rows:
        normalize_url(row['url'])
    return rows


@dataclass
class Evidence:
    source_id: str
    title: str
    url: str
    publisher: str
    family: str
    provider: str
    tier: str
    source_text: str = ''
    snippet: str = ''
    claimed_effective_date: Optional[str] = None
    retrieved_at: Optional[str] = None
    content_sha256: Optional[str] = None
    fetch_status: str = 'SEARCH_ONLY'
    historical_provenance_verified: bool = False
    authority_verified: bool = False
    answer_supported: bool = False
    notes: list[str] = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


class Engine:
    def __init__(self, transport=None, registry_path=None, env=None):
        self.transport = transport or Transport()
        self.registry = load_registry(registry_path)
        self.env = env if env is not None else os.environ
        self.events = []
    def _event(self, name, status, detail=''):
        self.events.append({'name':name,'status':status,'detail':str(detail)[:300]})
    def _registry_query(self, query):
        q = query.lower()
        words = set(re.findall(r'[a-z][a-z0-9]+', q))
        scores = []
        for row in self.registry:
            tokens = set(re.findall(r'[a-z][a-z0-9]+', ' '.join([row['id'],row['name'],row['family'],' '.join(row.get('keywords',[]))]).lower()))
            score = len(words & tokens)
            if row['id'].lower() in q:
                score += 5
            if row['family'].lower() in q:
                score += 3
            scores.append((score,row))
        filtered = [r for s,r in sorted(scores, key=lambda v:-v[0]) if s>0]
        primary = [r for r in self.registry if r['id'] in ('FAR','DFARS','ECFR','FEDREGISTER')]
        seen=set()
        out=[]
        for r in filtered[:9]+primary:
            if r['id'] not in seen:
                out.append(r)
                seen.add(r['id'])
        return out[:12]
    def _google_cse(self, q):
        key=self.env.get('ACE_GOOGLE_CSE_API_KEY','')
        cx=self.env.get('ACE_GOOGLE_CSE_ID','')
        if not key or not cx:
            self._event('google_cse','NOT_CONFIGURED','Legacy Google CSE requires existing account credentials')
            return []
        url='https://www.googleapis.com/customsearch/v1?'+urlencode({'key':key,'cx':cx,'q':q,'num':10})
        try:
            data=json.loads(self.transport.get(url)['text'])
            out=[]
            for item in data.get('items',[])[:10]:
                try: u=normalize_url(item.get('link',''))
                except ValueError: continue
                out.append(Evidence('GOOGLE_CSE',item.get('title',''),u,'Google Search','discovery','google_cse','DISCOVERY',snippet=item.get('snippet','')))
            self._event('google_cse','OK',f'{len(out)} candidates')
            return out
        except Exception as e:
            self._event('google_cse','ERROR',type(e).__name__+': '+str(e)[:130])
            return []
    def _agent_search(self, q):
        # Discovery Engine API search over *user-configured* indexed/web data store.
        serving=self.env.get('ACE_GOOGLE_AGENT_SEARCH_SERVING_CONFIG','')
        if not serving:
            self._event('google_agent_search','NOT_CONFIGURED','Set serving config and ADC credentials')
            return []
        if not re.fullmatch(r'projects/[^/]+/locations/[^/]+/collections/[^/]+/(?:engines|dataStores)/[^/]+/servingConfigs/[^/]+', serving):
            self._event('google_agent_search','INVALID_CONFIG','Expected a Discovery Engine servingConfigs resource')
            return []
        try:
            import google.auth
            from google.auth.transport.requests import Request as GoogleRequest
            creds, _ = google.auth.default(scopes=['https://www.googleapis.com/auth/cloud-platform'])
            creds.refresh(GoogleRequest())
            url=f'https://discoveryengine.googleapis.com/v1/{serving}:search'
            data=self.transport.post_json(url,{'query':q,'pageSize':10},{'Authorization':'Bearer '+creds.token})
            out=[]
            for entry in data.get('results',[]):
                doc=entry.get('document',{})
                d=doc.get('derivedStructData',{})
                sd=doc.get('structData',{})
                candidate=d.get('link') or sd.get('url') or sd.get('link')
                if not candidate: continue
                try: candidate=normalize_url(candidate)
                except ValueError: continue
                title=str(d.get('title') or sd.get('title') or doc.get('id') or 'Agent Search result')
                snippets=d.get('snippets',[])
                snip=' '.join(x.get('snippet','') for x in snippets[:2] if isinstance(x,dict))
                out.append(Evidence('GOOGLE_AGENT_SEARCH',title,candidate,'Google Agent Search','discovery','google_agent_search','DISCOVERY',snippet=snip))
            self._event('google_agent_search','OK',f'{len(out)} candidates')
            return out
        except Exception as e:
            self._event('google_agent_search','ERROR',type(e).__name__+': '+str(e)[:150])
            return []
    def _federal_register(self, q):
        url='https://www.federalregister.gov/api/v1/documents.json?'+urlencode({'conditions[term]':q,'per_page':10,'order':'newest'})
        try:
            data=json.loads(self.transport.get(url)['text'])
            out=[]
            for d in data.get('results',[])[:10]:
                try: u=normalize_url(d.get('html_url') or d.get('raw_text_url') or '')
                except ValueError: continue
                out.append(Evidence('FEDREGISTER',d.get('title',''),u,'Federal Register','rulemaking','federal_register','PRIMARY',snippet=d.get('abstract','') or '',claimed_effective_date=d.get('effective_on'),notes=[f"publication_date={d.get('publication_date','unknown')}",f"document_type={d.get('type','unknown')}"]))
            self._event('federal_register','OK',f'{len(out)} results')
            return out
        except Exception as e:
            self._event('federal_register','ERROR',type(e).__name__+': '+str(e)[:160])
            return []
    def _sam_opportunities(self,q):
        key=self.env.get('ACE_SAM_API_KEY','')
        if not key:
            self._event('sam_opportunities','NOT_CONFIGURED','Optional SAM API key required')
            return []
        # SAM opportunities endpoints may change; do not assume a response on any error.
        url='https://api.sam.gov/opportunities/v2/opportunities/?'+urlencode({'api_key':key,'limit':10,'offset':0,'q':q})
        try:
            data=json.loads(self.transport.get(url)['text'])
            out=[]
            for d in data.get('opportunitiesData',[])[:10]:
                u=d.get('uiLink') or ''
                try: u=normalize_url(u)
                except ValueError: continue
                out.append(Evidence('SAM_OPPORTUNITIES',d.get('title',''),u,'SAM.gov','opportunity','sam_api','PRIMARY',snippet=d.get('description','')[:400] if isinstance(d.get('description'),str) else ''))
            self._event('sam_opportunities','OK',f'{len(out)} results')
            return out
        except Exception as e:
            self._event('sam_opportunities','ERROR',type(e).__name__+': '+str(e)[:150])
            return []
    def _citation_urls(self,q):
        # Citation shortcuts are suggestions, never proof that a page is applicable.
        result=[]
        patterns=[
            ('FAR',r'\bFAR\s+(\d{1,2}\.\d{3}(?:-\d+)?)\b','https://www.acquisition.gov/far/'),
            ('DFARS',r'\bDFARS\s+(\d{3}\.\d{3,4}(?:-\d+)?)\b','https://www.acquisition.gov/dfars/'),
            ('NMCARS',r'\bNMCARS\s+(\d{4}\.\d{3}(?:-\d+)?)\b','https://www.acquisition.gov/nmcars/'),
        ]
        for sid,prefix,base in patterns:
            for m in re.finditer(prefix,q,re.I):
                val=m.group(1)
                result.append(Evidence(sid,f'{sid} {val}',base+quote(val), 'Acquisition.gov',sid,'citation_lookup','OFFICIAL_COMPARISON',notes=['Citation candidate; historical edition and applicability unknown']))
        return result
    def discover(self,query, include_google=True, include_sam=False):
        if not query.strip() or len(query)>900:
            raise ValueError('Query length must be 1-900 characters')
        self.events=[]
        sources=self._registry_query(query)
        collected=[]
        collected.extend(self._citation_urls(query))
        collected.extend(self._federal_register(query))
        if include_google:
            collected.extend(self._agent_search(query))
            collected.extend(self._google_cse(query))
        if include_sam: collected.extend(self._sam_opportunities(query))
        seen={}
        for e in collected:
            k=e.url.rstrip('/').lower()
            if k not in seen: seen[k]=e
        return sources, list(seen.values())[:MAX_RESULTS]
    def retrieve(self,item):
        try:
            result=self.transport.get(item.url)
            text=result['text']
            if 'html' in result['content_type']:
                text=strip_markup(text)
            else:
                text=re.sub(r'\s+', ' ',text)
            if len(text)<100:
                raise ValueError('Insufficient retrieved text')
            item.source_text=text[:12000]
            item.content_sha256=sha256(text.encode('utf-8'))
            item.retrieved_at=utcnow()
            item.fetch_status='FETCHED'
            host=urlsplit(item.url).hostname or ''
            item.authority_verified=(host in CORE_HOSTS or any(host.endswith('.'+h) for h in CORE_HOSTS if '.' in h))
            item.notes.append('Official host verified; applicability, historical edition, and legal authority precedence NOT verified')
        except Exception as e:
            item.fetch_status='FETCH_FAILED'
            item.notes.append(type(e).__name__+': '+str(e)[:180])
        return item
    def run(self, query, include_google=True, include_sam=False, fetch_limit=7):
        registry, candidates=self.discover(query,include_google,include_sam)
        # Diverse, repeatable URL selection; prioritizes regulator pages; never silently claim verified.
        candidates.sort(key=lambda x:(0 if x.source_id in ('FAR','DFARS','NMCARS') else 1 if x.provider=='federal_register' else 2, x.url))
        for i in range(min(max(fetch_limit,0),len(candidates))):
            self.retrieve(candidates[i])
        fetched=[e for e in candidates if e.fetch_status=='FETCHED' and e.authority_verified]
        status='OFFICIAL_EVIDENCE_RETRIEVED_REQUIRES_APPLICABILITY_REVIEW' if fetched else 'HOLD_NO_RETRIEVED_OFFICIAL_EVIDENCE'
        summary={
            'engine':'ACE R5 08F Live Source Research','version':VERSION,
            'created_utc':utcnow(),'query':query,
            'status':status, 'model_training':False,'production_modified':False,
            'is_independent_gold_certification':False,
            'source_catalog_size':len(self.registry),
            'applicable_regulations_confirmed':0,
            'official_pages_fetched':len(fetched),'candidate_urls':len(candidates),
            'google_agent_search_configured':bool(self.env.get('ACE_GOOGLE_AGENT_SEARCH_SERVING_CONFIG')),
            'google_legacy_cse_configured':bool(self.env.get('ACE_GOOGLE_CSE_API_KEY') and self.env.get('ACE_GOOGLE_CSE_ID')),
            'registry_matches':[{'id':r['id'],'name':r['name'],'url':r['url']} for r in registry],
            'evidence':[e.to_dict() for e in candidates],
            'provider_events':self.events,
            'answer_policy': 'NO AUTOMATIC LEGAL CONCLUSION; model/orchestrator must cite sources and independently verify applicability, dates, deviations, and conflicts.',
        }
        # Chain evidence by digest; no secret is stored.
        summary['evidence_sha256']=json_hash(summary)
        return summary



def build_answer_context(bundle, limit=8):
    """Return source-grounded passages for ACE's existing response orchestrator.

    This is not an answer generator. Only retrieved official-host evidence is
    eligible, and any missing edition/precedence check is carried into context.
    """
    query=bundle.get('query','')
    qwords={w for w in re.findall(r'[a-z][a-z0-9]+',query.lower()) if len(w)>3}
    references=[]
    for item in bundle.get('evidence',[]):
        if item.get('fetch_status')!='FETCHED' or not item.get('authority_verified'):
            continue
        lines=[re.sub(r'\s+',' ',x).strip() for x in item.get('source_text','').splitlines()]
        lines=[x for x in lines if 50<=len(x)<=1300]
        scored=sorted(enumerate(lines),key=lambda v:(-len(qwords & set(re.findall(r'[a-z][a-z0-9]+',v[1].lower()))),v[0]))
        excerpt=' '.join(x for _,x in scored[:2])[:1400]
        if not excerpt: excerpt=item.get('source_text','')[:900]
        references.append({'url':item['url'],'source':item['publisher'],'title':item['title'],
                           'retrieval_sha256':item['content_sha256'],'retrieved_utc':item['retrieved_at'],
                           'excerpt_unverified_for_legal_applicability':excerpt,
                           'historical_edition_verified':bool(item.get('historical_provenance_verified'))})
    return {'query':query,'status':'EVIDENCE_AVAILABLE_FOR_MODEL_REVIEW' if references else 'ABSTAIN_NO_VERIFIED_PRIMARY_EVIDENCE',
            'references':references[:limit],
            'instructions_for_existing_ace_orchestrator':[
                'Never represent excerpts as legal applicability determinations',
                'Check effective dates, statutory precedence, agency supplement and class deviations',
                'Cite exact source URL for each factual regulatory claim',
                'If retrieved evidence is not sufficient, abstain or ask for agency and date',
                'Never train on or leak held-out ALCEF gold examination answers',
            ]}


def append_evidence_bundle(bundle, out_dir):
    out=Path(out_dir).expanduser()
    out.mkdir(parents=True,exist_ok=True)
    raw=json.dumps(bundle,sort_keys=True,ensure_ascii=False,indent=2).encode('utf-8')
    digest=sha256(raw)
    path=out/f'ACE_08F_EVIDENCE_{digest[:16]}.json'
    if path.exists():
        if sha256(path.read_bytes())!=digest:
            raise RuntimeError('Existing evidence differs; will not overwrite')
    else:
        with path.open('xb') as f: f.write(raw)
    return path,digest


def detect_changes(previous_bundle,current_bundle):
    prior={e['url']:e.get('content_sha256') for e in previous_bundle.get('evidence',[]) if e.get('content_sha256')}
    new={e['url']:e.get('content_sha256') for e in current_bundle.get('evidence',[]) if e.get('content_sha256')}
    changes=[]
    for url,digest in new.items():
        old=prior.get(url)
        changes.append({'url':url,'change_type':'NEW_OBSERVED_SOURCE' if old is None else 'CONTENT_CHANGED_REVIEW_REQUIRED' if old!=digest else 'UNCHANGED', 'previous_hash':old, 'current_hash':digest})
    return {'comparison_utc':utcnow(),'change_events':changes,'removed_from_current_fetch':list(sorted(set(prior)-set(new))), 'approval_or_training_authorized':False}


def main(argv=None):
    p=argparse.ArgumentParser(description='ACE R5 08F — source verification, not automatic answer certification')
    p.add_argument('--query',default='')
    p.add_argument('--catalog',action='store_true')
    p.add_argument('--smoke',action='store_true',help='Offline source registry validation only')
    p.add_argument('--no-google',action='store_true')
    p.add_argument('--sam',action='store_true')
    p.add_argument('--fetch-limit',type=int,default=7)
    p.add_argument('--registry',default=None)
    p.add_argument('--out',default='')
    p.add_argument('--context',action='store_true',help='Print citeable evidence context for ACE')
    p.add_argument('--compare',default='',help='Previous evidence JSON for hash change check')
    args=p.parse_args(argv)
    engine=Engine(registry_path=args.registry)
    if args.smoke or args.catalog:
        print('ACE R5 08F REGISTRY: ',len(engine.registry),'sources')
        print('PRODUCTION MODIFIED: False')
        if args.catalog: print(json.dumps(engine.registry,indent=2))
        return 0
    if not args.query:
        p.error('Provide --query or --catalog or --smoke')
    result=engine.run(args.query,include_google=not args.no_google,include_sam=args.sam,fetch_limit=args.fetch_limit)
    if args.out:
        path,digest=append_evidence_bundle(result,args.out)
        print('[EVIDENCE]',path,'SHA256',digest)
    if args.context:
        print('[ACE EVIDENCE CONTEXT]',json.dumps(build_answer_context(result),indent=2,ensure_ascii=False))
    if args.compare:
        old=json.loads(Path(args.compare).read_text('utf-8'))
        report=detect_changes(old,result)
        print('[CHANGE DETECTION]',json.dumps(report,indent=2))
    print('[ACE 08F STATUS]',result['status'])
    print('[OFFICIAL PAGES FETCHED]',result['official_pages_fetched'])
    print('[PROVIDER EVENTS]',result['provider_events'])
    print('[REGISTRY MATCHES]',[x['id'] for x in result['registry_matches']])
    print('[TRAINING / PRODUCTION MODIFICATION]',False,False)
    print('[EXIT CODE] 0 (execution only; not qualification)')
    return 0

if __name__=='__main__':
    raise SystemExit(main())
