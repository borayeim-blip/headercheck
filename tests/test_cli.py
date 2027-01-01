import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from headercheck.cli import InputError, check_hsts, make_report, parse_headers, render


def report(data,scheme='unknown'):
    return make_report(parse_headers(data),scheme)


def by_header(result,name):
    return next(item for item in result['checks'] if item['header']==name)


class ParserTests(unittest.TestCase):
    def test_status_and_case(self):
        r=report(b'HTTP/1.1 200 Synthetic\r\nX-Content-Type-Options: nosniff\r\nx-CONTENT-type-options: nosniff\r\n\r\n')
        self.assertTrue(r['status_line_present'])
        self.assertEqual(r['valid_headers'],2)
        self.assertEqual(r['duplicate_known_headers'][0]['occurrences'],2)
        self.assertEqual(by_header(r,'X-Content-Type-Options')['status'],'review')

    def test_header_only_and_lf(self):
        r=report(b'x-content-type-options: nosniff\n')
        self.assertFalse(r['status_line_present'])
        self.assertEqual(r['invalid_lines'],[])
        self.assertEqual(by_header(r,'X-Content-Type-Options')['status'],'present')

    def test_optional_status_versions(self):
        for version in (b'1.0',b'1.1',b'2',b'2.0',b'3',b'3.0'):
            self.assertTrue(report(b'HTTP/'+version+b' 204\n\n')['status_line_present'])
        r=report(b'HTTP/2 BAD\nX: content\n')
        self.assertEqual(r['invalid_lines'],[{'line':1,'reason':'invalid_status_line'}])

    def test_invalid_lines_no_echo(self):
        raw=b'HTTP/2 200\nPRIVATE_LINE\n bad: FOLDED_SECRET\nBad Name: SECRET_VALUE\nGood: bad\x00SECRET\nX: valid\n\nBODY_SECRET\n'
        r=report(raw)
        self.assertEqual([x['reason'] for x in r['invalid_lines']],['missing_colon','obsolete_fold_or_leading_whitespace','invalid_field_name','invalid_field_value_control','unexpected_content_after_header_block'])
        for fmt in ('text','json'):
            data=render(r,fmt)
            for secret in ('PRIVATE_LINE','FOLDED_SECRET','SECRET_VALUE','SECRET','BODY_SECRET'):
                self.assertNotIn(secret,data)

    def test_empty_and_status_only(self):
        self.assertEqual(report(b'')['invalid_lines'][0]['reason'],'empty_header_input')
        self.assertEqual(report(b'\n')['invalid_lines'][0]['reason'],'empty_header_input')
        self.assertEqual(report(b'HTTP/2 204\n\n')['invalid_lines'],[])

    def test_multiple_blocks_flagged(self):
        r=report(b'HTTP/1.1 301 Redirect\nLocation: SECRET\n\nHTTP/2 200\nX-Content-Type-Options: nosniff\n')
        self.assertEqual(len(r['invalid_lines']),2)
        self.assertEqual(by_header(r,'X-Content-Type-Options')['status'],'missing')

    def test_redacts_sensitive_values_names(self):
        raw=b'HTTP/2 200 TOKEN_STATUS\nAuthorization: Bearer TOP_SECRET\nCookie: PASSWORD\nSet-Cookie: TOKEN=ABC\nSet-Cookie: TOKEN=DEF\nX-PRIVATE-IDENTIFIER: arbitrary\nX-PRIVATE-IDENTIFIER: second\nContent-Security-Policy: connect-src https://private.invalid/token\n'
        p=parse_headers(raw)
        self.assertNotIn('authorization',p.values)
        self.assertNotIn('set-cookie',p.values)
        r=make_report(p,'https')
        self.assertEqual(r['set_cookie_occurrences'],2)
        self.assertEqual(r['duplicate_other_header_names'],1)
        self.assertEqual(r['duplicate_known_headers'][0]['header'],'Set-Cookie')
        for fmt in ('text','json'):
            rendered=render(r,fmt)
            for secret in ('TOKEN_STATUS','TOP_SECRET','PASSWORD','TOKEN=ABC','TOKEN=DEF','X-PRIVATE-IDENTIFIER','arbitrary','https://private.invalid/token','Authorization'):
                self.assertNotIn(secret,rendered)

    def test_bare_carriage_return_is_invalid(self):
        self.assertEqual(report(b"X: value\r")["invalid_lines"][0]["reason"],"invalid_field_value_control")
        self.assertEqual(report(b"X: value\r\n")["invalid_lines"],[])

    def test_high_byte_allowed_not_echoed(self):
        r=report(b'X-Secret: \xff\xfe\n')
        self.assertEqual(r['valid_headers'],1)
        self.assertNotIn('X-Secret',render(r,'json'))

    def test_limits(self):
        with patch('headercheck.cli.MAX_BYTES',3):
            with self.assertRaises(InputError): parse_headers(b'X: a')
        with patch('headercheck.cli.MAX_LINE_BYTES',4):
            with self.assertRaises(InputError): parse_headers(b'X: 1234')
        with patch('headercheck.cli.MAX_LINES',1):
            with self.assertRaises(InputError): parse_headers(b'X: a\nY: b\n')
        with patch('headercheck.cli.MAX_HEADERS',1):
            with self.assertRaises(InputError): parse_headers(b'X: a\nY: b\n')


class EvaluationTests(unittest.TestCase):
    def test_hsts_context_and_zero(self):
        self.assertEqual(check_hsts([], 'unknown')[0],'context_dependent')
        self.assertEqual(check_hsts([], 'https')[0],'missing')
        self.assertEqual(check_hsts(['max-age=31536000'], 'http')[0],'context_dependent')
        self.assertEqual(check_hsts(['max-age=31536000; includeSubDomains'], 'https')[0],'present')
        self.assertEqual(check_hsts(['max-age="123"'], 'https')[0],'present')
        self.assertEqual(check_hsts(['max-age=0'], 'https')[0],'review')
        for value in ('max-age=-1','max-age=','max-age=10; max-age=20','includeSubDomains','max-age=99999999999999999999999'):
            self.assertEqual(check_hsts([value], 'https')[0],'review')
        self.assertEqual(check_hsts(['max-age=1','max-age=2'], 'https')[0],'review')

    def test_report_only_not_enforcing(self):
        r=report(b'Content-Security-Policy-Report-Only: default-src self\n')
        self.assertEqual(by_header(r,'Content-Security-Policy')['status'],'missing')
        self.assertEqual(by_header(r,'Content-Security-Policy')['reason'],'report_only_observed_not_enforcement')

    def test_csp_repeated_not_invalid(self):
        r=report(b'Content-Security-Policy: default-src self\nContent-Security-Policy: frame-ancestors none\n')
        self.assertEqual(by_header(r,'Content-Security-Policy')['status'],'present')
        self.assertEqual(by_header(r,'X-Frame-Options')['status'],'context_dependent')
        self.assertEqual(r['duplicate_known_headers'][0]['reason'],'repeatable_or_list_policy_context')
        self.assertEqual(r['invalid_lines'],[])

    def test_csp_empty(self):
        r=report(b'Content-Security-Policy: \n')
        self.assertEqual(by_header(r,'Content-Security-Policy')['status'],'review')

    def test_framing_malformed_and_recognized(self):
        self.assertEqual(by_header(report(b'X-Frame-Options: SAMEORIGIN\n'),'X-Frame-Options')['status'],'present')
        self.assertEqual(by_header(report(b'X-Frame-Options: DENY, SAMEORIGIN\n'),'X-Frame-Options')['status'],'review')
        self.assertEqual(by_header(report(b'X-Frame-Options: strange\n'),'X-Frame-Options')['status'],'review')

    def test_referrer_fallback_and_broad(self):
        r=report(b'Referrer-Policy: invalid, origin\nReferrer-Policy: unsafe-url\n')
        self.assertEqual(by_header(r,'Referrer-Policy')['status'],'context_dependent')
        self.assertEqual(by_header(r,'Referrer-Policy')['reason'],'last_recognized_policy_allows_broad_referrer_sharing')
        self.assertEqual(by_header(report(b'Referrer-Policy: invalid, no-referrer\n'),'Referrer-Policy')['status'],'present')
        self.assertEqual(by_header(report(b'Referrer-Policy: unknown\n'),'Referrer-Policy')['status'],'review')

    def test_cross_origin_context(self):
        r=report(b'Cross-Origin-Opener-Policy: same-origin\nCross-Origin-Embedder-Policy: credentialless\nCross-Origin-Resource-Policy: invalid\n')
        self.assertEqual(by_header(r,'Cross-Origin-Opener-Policy')['status'],'context_dependent')
        self.assertEqual(by_header(r,'Cross-Origin-Embedder-Policy')['status'],'context_dependent')
        self.assertEqual(by_header(r,'Cross-Origin-Resource-Policy')['status'],'review')


class InstalledCLI(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.base=Path(self.tmp.name)
        self.path=self.base/'PRIVATE_PATH.headers'
        self.path.write_bytes(b'HTTP/2 200\nAuthorization: TOP_SECRET\nX-Content-Type-Options: nosniff\n\n')

    def tearDown(self):
        self.tmp.cleanup()

    def invoke(self,*args,input=None):
        return subprocess.run([sys.executable,'-m','headercheck',*map(str,args)],cwd=self.base,input=input,capture_output=True,timeout=20)

    def test_cli_version_and_valid(self):
        self.assertEqual(self.invoke('--version').stdout.strip(),b'0.1.0')
        r=self.invoke(self.path,'--format','json')
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(json.loads(r.stdout)['valid_headers'],2)
        self.assertNotIn(b'TOP_SECRET',r.stdout)
        self.assertNotIn(b'PRIVATE_PATH',r.stdout+r.stderr)

    def test_cli_fail_on_review(self):
        self.assertEqual(self.invoke(self.path,'--scheme','https','--fail-on-review').returncode,1)
        valid=b'Strict-Transport-Security: max-age=123\nContent-Security-Policy: default-src self\nX-Content-Type-Options: nosniff\n'
        r=self.invoke('-','--scheme','https','--fail-on-review',input=valid)
        self.assertEqual(r.returncode,0,r.stderr)

    def test_cli_invalid_line_exit(self):
        r=self.invoke('-',input=b'INVALID_SECRET\n')
        self.assertEqual(r.returncode,1)
        self.assertNotIn(b'INVALID_SECRET',r.stdout+r.stderr)

    def test_cli_limit_no_partial(self):
        self.path.write_bytes(b'A'*(512*1024+1))
        r=self.invoke(self.path)
        self.assertEqual(r.returncode,2)
        self.assertEqual(r.stdout,b'')

    def test_cli_bad_path(self):
        r=self.invoke(self.base/'MISSING_PRIVATE.headers')
        self.assertEqual(r.returncode,2)
        self.assertNotIn(b'MISSING_PRIVATE',r.stderr)
        self.assertEqual(self.invoke('//server/share').returncode,2)
        self.assertEqual(self.invoke(self.base).returncode,2)

    def test_cli_symlink_refused(self):
        alias=self.base/'alias.headers'
        try:
            alias.symlink_to(self.path)
        except (OSError,NotImplementedError):
            self.skipTest('Symlink permission unavailable')
        self.assertEqual(self.invoke(alias).returncode,2)


if __name__=='__main__':
    unittest.main()
