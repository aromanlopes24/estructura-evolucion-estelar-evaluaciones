"""Versioned activity manifests; data only, never execute content or load a grading key."""
from __future__ import annotations
import copy, hashlib, json, math, re, random
from dataclasses import dataclass
from pathlib import Path
from datetime import datetime, timezone
from evaluation_config import EvaluationError

ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,79}\Z')
KINDS = {'practica','prueba','actividad','laboratorio','recuperacion','ejercicio'}

def valid_id(v):
    if not isinstance(v,str) or not ID_RE.fullmatch(v):
        raise EvaluationError('Identificador inválido (letras ASCII, números, guion y guion bajo).')
    return v

def txt(v, name, maxlen=8000):
    if not isinstance(v,str) or not v.strip() or len(v)>maxlen:
        raise EvaluationError(f'Campo {name} inválido.')
    return v

def exact_keys(obj, required, optional=()):
    if not isinstance(obj,dict) or not set(required)<=set(obj) or not set(obj)<=set(required)|set(optional):
        raise EvaluationError('Campos de manifiesto no reconocidos o incompletos. No incluya soluciones ni claves de corrección.')

def number(v):
    return isinstance(v,(int,float)) and not isinstance(v,bool) and math.isfinite(v)

def canonical(obj):
    return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf-8')

@dataclass(frozen=True)
class Activity:
    data: dict
    @property
    def id(self): return self.data['id']
    @property
    def version(self): return self.data['revision']
    @property
    def title(self): return self.data['title']
    @property
    def questions(self): return self.data['questions']
    @property
    def digest(self): return hashlib.sha256(canonical(self.data)).hexdigest()
    @property
    def mode(self): return 'calificada' if self.data['graded'] else 'sin_nota'
    @property
    def figures(self): return {q['figure'] for q in self.questions if q.get('figure')}


def parse_activity(raw):
    exact_keys(raw,('id','revision','title','kind','graded','instructions','duration_minutes','shuffle_questions','shuffle_options','questions'))
    valid_id(raw['id']); valid_id(raw['revision']); txt(raw['title'],'title',160); txt(raw['instructions'],'instructions',6000)
    if raw['kind'] not in KINDS: raise EvaluationError('Tipo de actividad inválido.')
    for k in ('graded','shuffle_questions','shuffle_options'):
        if type(raw[k]) is not bool: raise EvaluationError(f'{k} debe ser booleano.')
    duration=raw['duration_minutes']
    if duration is not None and (type(duration) is not int or not 1<=duration<=1440): raise EvaluationError('Duración inválida.')
    qs=raw['questions']
    if not isinstance(qs,list) or not 1<=len(qs)<=60: raise EvaluationError('Se requieren entre 1 y 60 preguntas.')
    ids=set()
    for q in qs:
        exact_keys(q,('id','type','title','prompt'),('options','unit','formula','figure','variants','points'))
        qid=valid_id(q['id'])
        if qid in ids: raise EvaluationError('Identificador de pregunta duplicado.')
        ids.add(qid); txt(q['title'],'title',160); txt(q['prompt'],'prompt')
        if q['type'] not in ('choice','numeric','text'): raise EvaluationError('Tipo de pregunta inválido.')
        for k in ('unit','formula'):
            if k in q: txt(q[k],k,1500)
        if 'figure' in q: valid_id(q['figure'])
        if 'points' in q and (not number(q['points']) or q['points']<0): raise EvaluationError('Puntaje inválido.')
        if q['type']=='choice':
            opts=q.get('options')
            if not isinstance(opts,list) or not 2<=len(opts)<=12: raise EvaluationError('Se requieren 2–12 alternativas.')
            oids=set(); texts=set()
            for o in opts:
                exact_keys(o,('id','text')); valid_id(o['id']); txt(o['text'],'option',2500)
                if o['id'] in oids or o['text'] in texts: raise EvaluationError('Alternativas duplicadas.')
                oids.add(o['id']); texts.add(o['text'])
        elif 'options' in q: raise EvaluationError('Alternativas sólo para choice.')
        if 'variants' in q:
            if q['type']!='numeric' or not isinstance(q['variants'],list) or not 1<=len(q['variants'])<=1000: raise EvaluationError('Variantes sólo para preguntas numéricas.')
            seen=set(); prompts=set()
            for v in q['variants']:
                exact_keys(v,('prompt','parameters')); txt(v['prompt'],'variant prompt')
                if not isinstance(v['parameters'],dict) or not v['parameters'] or any(not isinstance(k,str) or not number(x) for k,x in v['parameters'].items()): raise EvaluationError('Parámetros numéricos inválidos.')
                b=canonical(v['parameters'])
                if b in seen or v['prompt'] in prompts: raise EvaluationError('Variantes repetidas.')
                seen.add(b); prompts.add(v['prompt'])
    return Activity(copy.deepcopy(raw))

def load_activity(path):
    return parse_activity(json.loads(Path(path).read_text(encoding='utf-8')))

def check_roster_size(activity,n):
    for q in activity.questions:
        if 'variants' in q and len(q['variants'])<n:
            raise EvaluationError(f'{q["id"]}: variantes numéricas insuficientes para {n} estudiantes.')

def capacity(activity,n):
    return min(math.factorial(len(activity.questions)),n) if activity.data['shuffle_questions'] else 1

def rank_permutation(length,rank):
    pool=list(range(length)); out=[]
    for k in range(length,0,-1):
        i,rank=divmod(rank,math.factorial(k-1));out.append(pool.pop(i))
    return out

def randomized_order(activity, index, rng):
    n=len(activity.questions)
    if not activity.data['shuffle_questions']: return list(range(n))
    m=math.factorial(n)
    if m==1: return [0]
    # Affine permutation over ranks, avoiding materialization of n! permutations.
    a=rng.randrange(1,m)
    while math.gcd(a,m)!=1: a=rng.randrange(1,m)
    b=rng.randrange(m)
    return rank_permutation(n,(a*index+b)%m)

def read_gate(directory):
    g=json.loads((Path(directory)/'access.json').read_text(encoding='utf-8'))
    exact_keys(g,('open','published'),('opens_at','closes_at'))
    if type(g['open']) is not bool or type(g['published']) is not bool or (g['open'] and not g['published']): raise EvaluationError('Estado de acceso inválido.')
    dates={}
    for k in ('opens_at','closes_at'):
        v=g.get(k)
        if v is None:continue
        try: dt=datetime.fromisoformat(v)
        except (ValueError,TypeError): raise EvaluationError('Fecha de acceso inválida.') from None
        if dt.utcoffset() is None: raise EvaluationError('Fecha de acceso sin zona horaria.')
        dates[k]=dt
    if len(dates)==2 and dates['opens_at']>=dates['closes_at']: raise EvaluationError('Intervalo de acceso inválido.')
    return g,dates

def accepting(directory, now=None):
    g,dates=read_gate(directory); now=now or datetime.now(timezone.utc)
    return g['open'] and ('opens_at' not in dates or now>=dates['opens_at']) and ('closes_at' not in dates or now<dates['closes_at'])
