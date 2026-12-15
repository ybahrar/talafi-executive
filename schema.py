import json,math,re
FAC=['Maternity and Children Hospital Najran','Sharoorah General Hospital','King Khalid Hospital','New Najran General Hospital','Thar Hospital',"West Najran Maternity and Children's Hospital"]
FACT=['Task Factors','Work Environment Factors','Education & Training','Communication','Clinical','Team Factors','Patient Factors','Organizational Factors','Equipment / Supplies Factors','Staff Factors','Unknown']
COUNT=['SE','MRE','Unknown','RC','CF','Unknown RCA']; STATUS=['Due today','Overdue','RCA overdue','Verify completion','Missing due date']; SUMMARY=['Closure rate (date-based; provisional)','On-time closure rate (due cohort; provisional)']; KPI=['median','mean','within7','valid','total','preventable','nonpreventable','unknown','cluster','facility','historyComplete','complete']
def num(x):
 if x is None or type(x) is bool:return x
 if type(x) in (int,float) and math.isfinite(x) and x>=0:return x
 raise ValueError('Invalid numeric value')
def pick(d,keys):return {k:num(d[k]) for k in keys if k in d}
def groups(d,keys,allowed):return {k:pick(v,keys) for k,v in d.items() if allowed(k)}
def facility_name(x):
 return isinstance(x,str) and 0<len(x)<=200 and x==x.strip() and x not in ("Unknown", "__proto__", "constructor", "prototype") and not any(ord(c)<32 or ord(c)==127 for c in x)
def clean(v):
 return dict(scope='الفترة المنشورة',complete=bool(v['complete']),counts=pick(v['counts'],COUNT),summary=pick(v['summary'],SUMMARY),reporting=[num(x) for x in v['reporting']],rca=[num(x) for x in v['rca']],months=groups(v['months'],COUNT,lambda k:bool(re.fullmatch(r'\d{4}-\d{2}',k))),byFacility=groups(v['byFacility'],COUNT,facility_name),factorSplit=groups(v['factorSplit'],COUNT,lambda k:k in FACT),facilityOptions=[x for x in v['facilityOptions'] if facility_name(x)],alertCounts=pick(v['alertCounts'],STATUS),kpi36=pick(v['kpi36'],KPI))
