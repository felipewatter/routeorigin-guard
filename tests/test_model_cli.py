import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from routeorigin_guard.model import *
from routeorigin_guard.cli import main
from test_engine import example, NOW, ROOT

class ModelTests(unittest.TestCase):
    def setUp(self): self.p=example('policy');self.s=example('baseline')
    def bad_policy(self, edit):
        edit(self.p)
        with self.assertRaises(InputError): parse_policy(self.p)
    def bad_snapshot(self, edit):
        edit(self.s)
        with self.assertRaises(InputError): parse_snapshot(self.s,parse_policy(self.p),NOW)
    def test_policy_unknown(self): self.bad_policy(lambda d:d.update(extra=True))
    def test_policy_bool_schema(self): self.bad_policy(lambda d:d.update(schema_version=True))
    def test_policy_age_zero(self): self.bad_policy(lambda d:d.update(max_age_seconds=0))
    def test_policy_skew(self): self.bad_policy(lambda d:d.update(max_skew_seconds=7201))
    def test_policy_deny_bool(self): self.bad_policy(lambda d:d.update(deny_unlisted=1))
    def test_policy_empty(self): self.bad_policy(lambda d:d.update(contracts=[]))
    def test_duplicate_contract(self): self.bad_policy(lambda d:d['contracts'].append(d['contracts'][0]))
    def test_duplicate_origin(self): self.bad_policy(lambda d:d['contracts'][0].update(allowed_origins=[1,1]))
    def test_required_bool(self): self.bad_policy(lambda d:d['contracts'][0].update(required=1))
    def test_contract_as0(self): self.bad_policy(lambda d:d['contracts'][0].update(allowed_origins=[0]))
    def test_route_as0(self): self.bad_snapshot(lambda d:d['routes'][0].update(origin=0))
    def test_route_asn_bool(self): self.bad_snapshot(lambda d:d['routes'][0].update(origin=True))
    def test_route_asn_overflow(self): self.bad_snapshot(lambda d:d['routes'][0].update(origin=4294967296))
    def test_route_asn_max(self):
        self.s['routes'][0]['origin']=4294967295;parse_snapshot(self.s,parse_policy(self.p),NOW)
    def test_host_bits(self): self.bad_snapshot(lambda d:d['routes'][0].update(prefix='192.0.2.1/24'))
    def test_invalid_cidr(self): self.bad_snapshot(lambda d:d['routes'][0].update(prefix='192.0.2.0/33'))
    def test_no_slash(self): self.bad_snapshot(lambda d:d['routes'][0].update(prefix='192.0.2.0'))
    def test_ipv6_scope(self): self.bad_snapshot(lambda d:d['routes'][0].update(prefix='fe80::%eth0/64'))
    def test_noncanonical(self): self.bad_snapshot(lambda d:d['routes'][0].update(prefix='2001:0db8::/32'))
    def test_ipv6_full_length(self): self.assertEqual(str(network('ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128')),'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128')
    def test_maxlength_too_short(self): self.bad_snapshot(lambda d:d['vrps'][0].update(max_length=23))
    def test_maxlength_too_long(self): self.bad_snapshot(lambda d:d['vrps'][0].update(max_length=33))
    def test_maxlength_bool(self): self.bad_snapshot(lambda d:d['vrps'][0].update(max_length=True))
    def test_empty_vrps(self): self.bad_snapshot(lambda d:d.update(vrps=[]))
    def test_empty_routes(self): self.s['routes']=[];self.assertFalse(parse_snapshot(self.s,parse_policy(self.p),NOW).routes)
    def test_duplicate_route(self): self.bad_snapshot(lambda d:d['routes'].append(d['routes'][0]))
    def test_duplicate_vrp(self): self.bad_snapshot(lambda d:d['vrps'].append(d['vrps'][0]))
    def test_stale(self): self.bad_snapshot(lambda d:d.update(routes_at='2026-12-03T08:59:59Z'))
    def test_future(self): self.bad_snapshot(lambda d:d.update(vrps_at='2026-12-03T11:00:01Z'))
    def test_skew(self): self.bad_snapshot(lambda d:d.update(vrps_at='2026-12-03T10:05:01Z'))
    def test_age_boundary(self):
        self.s.update(routes_at='2026-12-03T09:00:00Z',vrps_at='2026-12-03T09:05:00Z');parse_snapshot(self.s,parse_policy(self.p),NOW)
    def test_bad_date(self): self.bad_snapshot(lambda d:d.update(routes_at='2026-02-30T10:00:00Z'))
    def test_offset(self): self.bad_snapshot(lambda d:d.update(routes_at='2026-12-03T10:00:00+00:00'))
    def test_unknown_route_field(self): self.bad_snapshot(lambda d:d['routes'][0].update(as_path=[]))
    def test_route_budget(self):
        with patch('routeorigin_guard.model.MAX_ROUTES',1): self.bad_snapshot(lambda d:None)
    def test_vrp_budget(self):
        with patch('routeorigin_guard.model.MAX_VRPS',1): self.bad_snapshot(lambda d:None)
    def test_strict_json(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'data'
            for raw in (b'{"x":1,"x":2}',b'{"x":NaN}',b'{"x":1.1}',b'\xff',b'{',b'['*3000):
                with self.subTest(raw=raw[:20]):
                    p.write_bytes(raw)
                    with self.assertRaises(InputError): load(p)
            p.write_bytes(b'{"x":1}'); self.assertEqual(load(p),{'x':1})
            with patch('routeorigin_guard.model.MAX_BYTES',2):
                with self.assertRaises(InputError): load(p)
            with self.assertRaises(InputError): load(p.with_name('missing'))
    def test_nonregular(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(InputError): load(d)
            if hasattr(os,'mkfifo'):
                p=Path(d)/'pipe';os.mkfifo(p)
                with self.assertRaises(InputError): load(p)
            p=Path(d)/'regular';p.write_text('{}');l=Path(d)/'link'
            try:l.symlink_to(p)
            except (OSError,NotImplementedError):return
            with self.assertRaises(InputError): load(l)

class CLITests(unittest.TestCase):
    def run_cli(self,*args):
        return subprocess.run([sys.executable,'-m','routeorigin_guard',*args],cwd=ROOT,env=dict(os.environ,PYTHONPATH=str(ROOT/'src')),capture_output=True,text=True,timeout=20)
    def args(self, name='baseline'):return ['--policy','examples/policy.json','--snapshot',f'examples/{name}.json','--as-of','2026-12-03T11:00:00Z']
    def test_version(self):self.assertEqual(self.run_cli('--version').stdout.strip(),'RouteOrigin Guard 1.0.0')
    def test_help(self):self.assertEqual(self.run_cli('--help').returncode,0)
    def test_good(self):self.assertEqual(self.run_cli('audit',*self.args()).returncode,0)
    def test_compare(self):
        p=self.run_cli('compare',*self.args('candidate'),'--baseline','examples/baseline.json','--format','json');self.assertEqual(p.returncode,1);self.assertEqual(json.loads(p.stdout)['finding_count'],11)
    def test_sarif(self):self.assertEqual(json.loads(self.run_cli('audit',*self.args('candidate'),'--format','sarif').stdout)['version'],'2.1.0')
    def test_reversed(self):self.assertEqual(self.run_cli('compare',*self.args(),'--baseline','examples/candidate.json').returncode,2)
    def test_no_path_leak(self):
        p=self.run_cli('audit','--policy','SECRET_FILE',*self.args()[2:]);self.assertEqual(p.returncode,2);self.assertNotIn('SECRET_FILE',p.stderr);self.assertEqual(p.stdout,'')
    def test_abbreviation(self):self.assertEqual(self.run_cli('audit','--pol','x',*self.args()[2:]).returncode,2)
    def test_inprocess_formats(self):
        for fmt in ('text','json','sarif'):
            with self.subTest(fmt=fmt),contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(['audit','--policy',str(ROOT/'examples/policy.json'),'--snapshot',str(ROOT/'examples/candidate.json'),'--as-of','2026-12-03T11:00:00Z','--format',fmt]),1);self.assertTrue(out.getvalue())
    def test_inprocess_failure(self):
        with patch('routeorigin_guard.cli.load',side_effect=OSError('secret')),contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(['audit','--policy','p','--snapshot','s','--as-of','2026-12-03T11:00:00Z']),2);self.assertNotIn('secret',err.getvalue())
