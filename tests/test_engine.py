import copy
import ipaddress
import json
import random
import unittest
from pathlib import Path
from routeorigin_guard.model import *
from routeorigin_guard.engine import *
ROOT = Path(__file__).resolve().parents[1]
NOW = timestamp('2026-12-03T11:00:00Z')
def example(name): return json.loads((ROOT/'examples'/f'{name}.json').read_text())
def parsed(name): return parse_snapshot(example(name), parse_policy(example('policy')), NOW)
def route(prefix, origin): return Route(network(prefix), origin)
def vrp(prefix, length, origin): return VRP(network(prefix), length, origin)

class ROVTests(unittest.TestCase):
    def state(self, r, *v): return VRPIndex(v).classify(r)
    def test_exact(self): self.assertEqual(self.state(route('192.0.2.0/24',1),vrp('192.0.2.0/24',24,1))['state'],'Valid')
    def test_notfound(self): self.assertEqual(self.state(route('192.0.2.0/24',1),vrp('198.51.100.0/24',24,1))['state'],'NotFound')
    def test_wrong_origin(self): self.assertEqual(self.state(route('192.0.2.0/24',2),vrp('192.0.2.0/24',24,1))['reason'],'origin-mismatch')
    def test_maxlength(self): self.assertEqual(self.state(route('192.0.2.0/25',1),vrp('192.0.2.0/24',24,1))['reason'],'max-length')
    def test_more_specific_vrp_not_cover(self): self.assertEqual(self.state(route('192.0.2.0/24',1),vrp('192.0.2.0/25',25,1))['state'],'NotFound')
    def test_any_match_not_longest(self):
        result=self.state(route('192.0.2.0/25',1),vrp('192.0.2.0/24',25,1),vrp('192.0.2.0/25',25,2))
        self.assertEqual((result['state'],result['covering_vrps'],result['matching_vrps']),('Valid',2,1))
    def test_as0(self): self.assertEqual(self.state(route('192.0.2.0/24',1),vrp('192.0.2.0/24',24,0))['state'],'Invalid')
    def test_as0_does_not_override_match(self): self.assertEqual(self.state(route('192.0.2.0/24',1),vrp('192.0.2.0/24',24,0),vrp('192.0.2.0/24',24,1))['state'],'Valid')
    def test_v6(self): self.assertEqual(self.state(route('2001:db8:1::/48',1),vrp('2001:db8::/32',48,1))['state'],'Valid')
    def test_family_separation(self): self.assertEqual(self.state(route('::/0',1),vrp('0.0.0.0/0',32,1))['state'],'NotFound')
    def test_default(self): self.assertEqual(self.state(route('2001:db8::/32',1),vrp('::/0',128,1))['state'],'Valid')
    def test_host(self): self.assertEqual(self.state(route('2001:db8::1/128',1),vrp('2001:db8::/32',128,1))['state'],'Valid')
    def test_multiple_lengths(self): self.assertEqual(self.state(route('192.0.2.0/26',1),vrp('192.0.2.0/24',25,1),vrp('192.0.2.0/24',26,1),vrp('192.0.2.0/24',28,1))['matching_vrps'],2)
    def test_random_oracle(self):
        rng=random.Random(9831)
        for family,bits in [(4,32),(6,128)]:
            cls=ipaddress.IPv4Network if family==4 else ipaddress.IPv6Network
            for _ in range(20):
                prefix=cls((rng.getrandbits(bits),rng.randrange(bits+1)),strict=False)
                records=set()
                for __ in range(80):
                    length=rng.randrange(prefix.prefixlen+1)
                    base=prefix.supernet(new_prefix=length) if length<prefix.prefixlen else prefix
                    records.add(VRP(base,rng.randrange(length,bits+1),rng.randrange(4)))
                index=VRPIndex(records)
                for __ in range(20):
                    r=Route(prefix,rng.randrange(1,5))
                    covers=[v for v in records if r.prefix.subnet_of(v.prefix)]
                    matches=[v for v in covers if v.origin==r.origin and v.max_length>=r.prefix.prefixlen]
                    actual=index.classify(r)
                    self.assertEqual((actual['state'],actual['covering_vrps'],actual['matching_vrps']),('Valid' if matches else 'Invalid' if covers else 'NotFound',len(covers),len(matches)))

class ContractTests(unittest.TestCase):
    def setUp(self): self.p=parse_policy(example('policy')); self.b=parsed('baseline'); self.c=parsed('candidate')
    def test_good(self): self.assertEqual(report(self.p,self.b,'high',NOW)['finding_count'],0)
    def test_all_rules(self): self.assertEqual({x['rule'] for x in report(self.p,self.c,'high',NOW,self.b)['findings']},set(RULES))
    def test_baseline_same(self): self.assertEqual(report(self.p,self.c,'high',NOW,self.c)['finding_count'],0)
    def test_existing_visible(self): self.assertGreater(report(self.p,self.c,'high',NOW,self.c)['candidate_finding_count'],0)
    def test_missing_required(self): self.assertTrue(any(f['rule']=='ROG005' and f['prefix']=='198.51.100.0/24' for f in evaluate(self.p,self.c)[1]))
    def test_independent_contract(self):
        d=example('baseline');d['vrps'].append({'prefix':'192.0.2.0/24','max_length':24,'origin':64500});d['routes'].append({'prefix':'192.0.2.0/24','origin':64500})
        rows,f=evaluate(self.p,parse_snapshot(d,self.p,NOW));self.assertEqual([x['rule'] for x in f],['ROG003']);self.assertEqual(next(x for x in rows if x['origin']==64500)['state'],'Valid')
    def test_allow_notfound(self):
        d=example('policy');d['contracts'][0]['require_valid']=False;p=parse_policy(d);s=example('baseline');s['vrps'].pop(0);self.assertEqual(evaluate(p,parse_snapshot(s,p,NOW))[1],[])
    def test_notfound_required(self):
        s=example('baseline');s['vrps'].pop(0);self.assertEqual({f['rule'] for f in evaluate(self.p,parse_snapshot(s,self.p,NOW))[1]},{'ROG002','ROG005'})
    def test_unlisted_optional(self):
        d=example('policy');d['deny_unlisted']=False;p=parse_policy(d);self.assertFalse(any(x['rule']=='ROG004' for x in evaluate(p,self.c)[1]))
    def test_invalid_always_finding(self):
        d=example('policy');d['deny_unlisted']=False;self.assertTrue(any(x['rule']=='ROG001' for x in evaluate(parse_policy(d),self.c)[1]))
    def test_impact(self):
        r=report(self.p,self.c,'high',NOW,self.b);a=next(i for i in r['impact'] if i['prefix']=='2001:db8:1::/48');self.assertEqual((a['baseline_vrp_result']['state'],a['candidate_vrp_result']['state']),('Valid','Invalid'));self.assertEqual((r['vrps_added'],r['vrps_removed']),(1,1))
    def test_thresholds(self): self.assertEqual(report(self.p,self.c,'none',NOW)['gate'],'passed');self.assertEqual(report(self.p,self.c,'critical',NOW)['gate'],'blocked')
    def test_sarif(self): self.assertEqual(len(sarif(report(self.p,self.c,'high',NOW))['runs'][0]['results']),report(self.p,self.c,'high',NOW)['finding_count'])
    def test_order_invariance(self):
        d=example('candidate');d['routes'].reverse();d['vrps'].reverse();self.assertEqual(report(self.p,self.c,'high',NOW,self.b),report(self.p,parse_snapshot(d,self.p,NOW),'high',NOW,self.b))
