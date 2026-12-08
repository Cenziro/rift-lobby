"""Exact lexicographic team selection using mixed-integer optimization.

The optimizer selects ten of N participants for two teams, respecting permitted
roles.  Scaled integer weights and rational comparisons avoid display rounding.
"""
from dataclasses import dataclass
from fractions import Fraction
from decimal import Decimal, InvalidOperation
from collections import Counter
import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp
from scipy.sparse import csr_matrix

ROLES = ('Топ', 'Лес', 'Мид', 'АДК', 'Поддержка')
BASE = {'Не указан':'10','Железо':'1','Бронза':'1.5','Серебро':'2.5','Золото':'4','Платина':'5','Изумруд':'7','Алмаз':'10','Мастер':'14','Грандмастер':'18','Претендент':'24'}
TOP = {'Мастер','Грандмастер','Претендент'}

@dataclass(frozen=True)
class Player:
    id: str
    rank: str
    lp: int
    main: str
    allowed: tuple[str, str]
    order: int
    override: str | None = None


def base_weight(p: Player) -> Fraction:
    if p.rank not in BASE or type(p.lp) is not int or p.lp < 0:
        raise ValueError('Неверный ранг или LP')
    if p.main not in ROLES or len(p.allowed) != 2 or len({p.main, *p.allowed}) != 3 or any(r not in ROLES for r in p.allowed):
        raise ValueError('Неверные роли игрока')
    if p.override is not None:
        try:
            value = Fraction(Decimal(str(p.override)))
        except (ValueError, InvalidOperation, ZeroDivisionError):
            raise ValueError('Некорректный индивидуальный вес')
        if value <= 0 or value > 1000 or value.denominator > 100:
            raise ValueError('Индивидуальный вес должен быть положительным, не более 1000, с максимум двумя знаками после запятой')
        return value
    return Fraction(BASE[p.rank]) + (p.lp // 250 if p.rank in TOP else 0)


def select_teams(players: list[Player]) -> dict:
    if len(players) < 10:
        return {'status':'not_enough_players', 'count':len(players)}
    if len({p.id for p in players}) != len(players) or len({p.order for p in players}) != len(players):
        raise ValueError('ID и порядок записи должны быть уникальны')
    players=sorted(players,key=lambda p:p.order)
    weights=[base_weight(p) for p in players]
    # Every weight uses at most 2 decimal places; non-primary is 2/3.
    # Multiplication by 300 converts both cases to integer units.
    units=[int(w*300) for w in weights]
    n=len(players); k=n*10
    def idx(i,t,r): return i*10+t*5+r
    a=np.zeros(k);b=np.zeros(k);m=np.zeros(k); upper=np.zeros(k)
    for i,p in enumerate(players):
        for t in range(2):
            for r,role in enumerate(ROLES):
                j=idx(i,t,r)
                if role in (p.main,*p.allowed):
                    upper[j]=1; v=units[i] if role==p.main else units[i]*2//3
                    (a if t==0 else b)[j]=v; m[j]=int(role==p.main)
    rows=[];lower=[];hi=[]
    for t in range(2):
        for r in range(5):
            row=np.zeros(k)
            for i in range(n):row[idx(i,t,r)]=1
            rows.append(row);lower.append(1);hi.append(1)
    for i in range(n):
        row=np.zeros(k);row[i*10:(i+1)*10]=1;rows.append(row);lower.append(0);hi.append(1)
    def solve(objective,extra=()):
        rr=rows+[x[0] for x in extra];lo=lower+[x[1] for x in extra];up=hi+[x[2] for x in extra]
        result=milp(c=objective,integrality=np.ones(k),bounds=Bounds(np.zeros(k),upper),constraints=LinearConstraint(csr_matrix(np.array(rr)),np.array(lo),np.array(up)),options={'mip_rel_gap':0,'time_limit':30})
        if result.status==2:return None
        if not result.success:raise RuntimeError('Не удалось доказать оптимальность подбора: '+str(result.message))
        return np.rint(result.x).astype(int)
    # Fix which team's weight is the greater one. Swapping the two teams is equivalent.
    orientation=[(a-b,0,np.inf)]
    def primary(x):return int(round(m@x))
    def totals(x):return int(round(a@x)),int(round(b@x))
    def ratio(x):
        aa,bb=totals(x);return Fraction(aa-bb,aa)
    threshold=orientation+[(17*a-20*b,-np.inf,0)]
    def max_primary(extra):
        x=solve(-m,extra)
        return None if x is None else primary(x)
    def best_ratio(extra):
        # Dinkelbach's algorithm: minimize (A-B)/A, A>=B. Values are integer.
        q=Fraction(1,1)
        seen=set()
        for _ in range(200):
            x=solve((a-b)*q.denominator-a*q.numerator,extra)
            if x is None:return None
            nxt=ratio(x)
            if nxt==q:return (nxt,x)
            if nxt in seen:raise RuntimeError('Подбор не сошёлся')
            seen.add(nxt);q=nxt
        raise RuntimeError('Подбор не сошёлся за допустимое число шагов')
    def exact_ratio_constraint(q):
        return ((a-b)*q.denominator-a*q.numerator,-np.inf,0)
    def earliest(extra):
        fixed=list(extra)
        for i in range(n):
            row=np.zeros(k);row[i*10:(i+1)*10]=1
            x=solve(np.zeros(k),fixed+[(row,1,1)])
            fixed.append((row,1,1) if x is not None else (row,0,0))
        x=solve(np.zeros(k),fixed)
        if x is None:raise RuntimeError('Ошибка выбора участников')
        return x
    def pack(x):
        teams=[[],[]]; selected=set(); aa,bb=totals(x)
        for t in range(2):
            for r,role in enumerate(ROLES):
                found=[i for i in range(n) if x[idx(i,t,r)]]
                if len(found)!=1:raise RuntimeError('Некорректный результат')
                i=found[0];selected.add(i);p=players[i]
                value=weights[i] if role==p.main else weights[i]*Fraction(2,3)
                teams[t].append({'id':p.id,'role':role,'is_primary':role==p.main,'weight':float(value)})
        return {'teams':teams,'weights':[aa/300,bb/300],'difference_percent':float(Fraction(aa-bb,aa)*100),'primary_count':primary(x),'reserve':[p.id for i,p in enumerate(players) if i not in selected]}
    eligible=max_primary(threshold)
    if eligible is not None:
        constraints=threshold+[(m,eligible,eligible)]
        best=best_ratio(constraints)
        x=earliest(constraints+[exact_ratio_constraint(best[0])])
        return {'status':'balanced','recommended':pack(x)}
    maxmain=max_primary(orientation)
    if maxmain is None:return {'status':'roles_infeasible'}
    role_constraints=orientation+[(m,maxmain,maxmain)]
    role_best=best_ratio(role_constraints)
    role_x=earliest(role_constraints+[exact_ratio_constraint(role_best[0])])
    bal_best=best_ratio(orientation)
    ratio_constraint=exact_ratio_constraint(bal_best[0])
    balance_m=max_primary(orientation+[ratio_constraint])
    balance_x=earliest(orientation+[ratio_constraint,(m,balance_m,balance_m)])
    result={'status':'over_threshold','role_priority':pack(role_x),'balance_priority':pack(balance_x)}
    return result
