import json, sqlite3, datetime, re
import pandas as pd
import streamlit as st

st.set_page_config(page_title='CloudGuard S3 Auditor', layout='wide')
DB='cloudguard.db'
with sqlite3.connect(DB) as db:
    db.execute('CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, time TEXT, mode TEXT, results TEXT)')

def demo():
    return [dict(name='secure-demo', public=False, block=True, acl=False, versioning=True, logging=True, encryption='AES256', classification='Internal'), dict(name='employee-demo', public=True, block=False, acl=False, versioning=True, logging=False, encryption='AES256', classification='Confidential'), dict(name='backup-demo', public=False, block=True, acl=False, versioning=False, logging=False, encryption='AES256', classification='Internal'), dict(name='policy-demo', public=False, block=False, acl=True, versioning=True, logging=True, encryption='AES256', classification='Restricted')]

def assess(b):
    findings=[]
    def add(control, points, evidence, fix):
        findings.append(dict(bucket=b['name'],control=control,points=points,evidence=evidence,remediation=fix))
    if b.get('public') is True: add('Public policy status',35,'Public policy reported; effective access requires review','Review policy and restrict unintended access')
    if b.get('block') is False: add('Public access protection',15,'Not all protection controls enabled','Review and enable appropriate public access blocks')
    if b.get('acl') is True: add('ACL review',20,'Public grant in configuration evidence','Review grants and object ownership')
    if b.get('versioning') is False: add('Versioning',5,'Versioning not enabled','Enable if recovery requirements demand it')
    if b.get('logging') is False: add('Logging',5,'Bucket access logging not enabled','Review logging requirements and alternative audit coverage')
    if b.get('encryption') == 'Unknown': add('Encryption review',0,'Encryption evidence unavailable','Verify encryption configuration')
    for k in ('public','block','acl','versioning','logging'):
        if b.get(k) is None: add(k+' evidence unavailable',0,'Unknown; not a pass','Obtain authorized configuration evidence')
    exposure=min(35,sum(f['points'] for f in findings if f['control'] in ('Public policy status','Public access protection')))
    other=sum(f['points'] for f in findings if f['control'] not in ('Public policy status','Public access protection'))
    sensitivity={'Public':0,'Internal':10,'Confidential':20,'Restricted':25}.get(b.get('classification'),0) if exposure or b.get('acl') else 0
    score=min(100,exposure+other+sensitivity)
    return dict(bucket=b['name'],classification=b.get('classification','Unknown'),score=score,severity='Critical' if score>=75 else 'High' if score>=50 else 'Medium' if score>=25 else 'Low',unknown=sum(f['points']==0 for f in findings),findings=findings)

def live():
    # Only explicitly selected, administrator-authorized bucket configuration.
    import boto3
    from botocore.exceptions import ClientError
    client=boto3.client('s3')
    name=st.session_state.get('bucket_name','').strip()
    if not name: raise ValueError('Enter your authorized bucket name.')
    def read(method):
        try: return getattr(client,method)(Bucket=name)
        except ClientError: return None
    p=read('get_bucket_policy_status'); a=read('get_public_access_block'); v=read('get_bucket_versioning'); l=read('get_bucket_logging'); e=read('get_bucket_encryption')
    # ACL and full policy review use administrator-provided sanitized evidence below.
    return [dict(name=name,public=p.get('PolicyStatus',{}).get('IsPublic') if p else None,block=all(a['PublicAccessBlockConfiguration'].values()) if a else None,acl=None,versioning=v.get('Status')=='Enabled' if v is not None else None,logging=bool(l.get('LoggingEnabled')) if l is not None else None,encryption=e['ServerSideEncryptionConfiguration']['Rules'][0]['ApplyServerSideEncryptionByDefault']['SSEAlgorithm'] if e else 'Unknown',classification=st.session_state.get('classification','Unknown'))]

st.title('CloudGuard | S3 Security Auditor')
st.caption('Read-only authorized configuration review • No public probing or automatic changes')
mode=st.sidebar.radio('Mode',['Demo Lab','AWS Live Audit','Configuration Import'])
if mode=='AWS Live Audit':
    st.sidebar.text_input('Your authorized bucket name',key='bucket_name')
    st.sidebar.selectbox('Administrator-assigned classification',['Unknown','Public','Internal','Confidential','Restricted'],key='classification')
    st.sidebar.caption('Uses existing authorized AWS credentials. Account-level controls and full ACL evidence require separate review.')
if mode=='Configuration Import':
    upload=st.sidebar.file_uploader('Sanitized configuration JSON',type=['json'])
    st.sidebar.download_button('Download example schema',json.dumps(demo(),indent=2),'example.json')
if st.sidebar.button('Run assessment'):
    try:
        buckets=demo() if mode=='Demo Lab' else live() if mode=='AWS Live Audit' else json.load(upload) if upload else []
        if not isinstance(buckets,list) or not buckets: raise ValueError('Provide a nonempty configuration list.')
        results=[assess(b) for b in buckets]
        with sqlite3.connect(DB) as db: db.execute('INSERT INTO scans(time,mode,results) VALUES(?,?,?)',(datetime.datetime.now(datetime.timezone.utc).isoformat(),mode,json.dumps(results)))
        st.session_state['results']=results; st.session_state['result_mode']=mode
    except Exception as exc: st.error(str(exc))
results=st.session_state.get('results',[])
tabs=st.tabs(['Overview','Findings','Data classification','Policy & ACL review','Scout Suite','History','Reports'])
with tabs[0]:
    if results:
        st.info('Assessment source: '+st.session_state['result_mode'])
        cols=st.columns(4)
        for col,label,val in zip(cols,['Buckets','Findings','High / Critical','Unknown checks'],[len(results),sum(len(r['findings']) for r in results),sum(r['score']>=50 for r in results),sum(r['unknown'] for r in results)]): col.metric(label,val)
        df=pd.DataFrame([{k:v for k,v in r.items() if k!='findings'} for r in results]); st.dataframe(df); st.bar_chart(df.set_index('bucket')['score'])
    else: st.info('Select a mode and run assessment.')
with tabs[1]:
    st.dataframe(pd.DataFrame([f for r in results for f in r['findings']]))
    st.caption('Scores are illustrative project rules, not AWS severity ratings. Unknown evidence is not a security pass.')
with tabs[2]:
    st.write('Classify synthetic sample text locally. Do not upload real personal information or secrets.')
    sample=st.text_area('Synthetic sample','employee_id,department\nDEMO-001,Finance')
    if st.button('Classify sample'):
        label = (
            'Restricted' if re.search(r'password|secret|bank_account|credit_card', sample, re.I)
            else 'Confidential' if re.search(r'employee_id|customer_id|salary', sample, re.I)
            else 'Public' if re.search(r'public brochure|public product information|public document|public announcement', sample, re.I)
            else 'Internal'
        )      
        st.write('Heuristic classification:',label)
with tabs[3]:
    st.write('Review sanitized administrator-provided policy and ACL evidence. This is a checklist, not a full IAM evaluator.')
    policy=st.text_area('Sanitized policy JSON')
    if st.button('Review policy structure'):
        try:
            obj=json.loads(policy); statements=obj.get('Statement',[]); statements=[statements] if isinstance(statements,dict) else statements
            st.dataframe(pd.DataFrame([{'Effect':s.get('Effect'),'Principal':str(s.get('Principal')),'Action':str(s.get('Action')),'Condition present':bool(s.get('Condition'))} for s in statements]))
            st.warning('Review effective access with your administrator; conditions, explicit denies and account controls matter.')
        except Exception as exc: st.error(str(exc))
    st.write('ACL review: confirm object ownership, whether ACLs are enabled, and whether grants are approved. Record reviewed ACL status in configuration import.')
with tabs[4]:
    st.write('Import an existing Scout Suite report generated by your authorized cloud administrator. No live Scout Suite execution is performed by this app.')
    report=st.file_uploader('Scout Suite HTML or JSON report',type=['html','json'])
    if report:
        st.success('Report attached for manual comparison: '+report.name)
        st.download_button('Download original report',report.getvalue(),report.name)
    st.text_area('Record Scout Suite findings and comparison notes',key='scout_notes')
with tabs[5]:
    with sqlite3.connect(DB) as db: history=pd.read_sql_query('SELECT * FROM scans ORDER BY id DESC',db)
    st.dataframe(history.drop(columns=['results']))
    if len(history)>=2:
        a=st.selectbox('Earlier scan',history.id.tolist(),index=1); b=st.selectbox('Later scan',history.id.tolist())
        x=history[history.id==a].iloc[0]; y=history[history.id==b].iloc[0]
        if x['mode']!=y['mode']: st.warning('Different assessment modes; comparison may be misleading.')
        old={r['bucket']:r['score'] for r in json.loads(x.results)}; new={r['bucket']:r['score'] for r in json.loads(y.results)}
        st.dataframe(pd.DataFrame([{'bucket':k,'before':old[k],'after':new[k],'change':new[k]-old[k]} for k in old.keys() & new.keys()]))
with tabs[6]:
    if results:
        st.download_button('JSON report',json.dumps({'mode':st.session_state['result_mode'],'results':results,'scout_notes':st.session_state.get('scout_notes','')},indent=2),'assessment.json')
        st.download_button('CSV findings',pd.DataFrame([f for r in results for f in r['findings']]).to_csv(index=False),'findings.csv')
