"""Syntax, DNS evidence and no-route/unknown distinctions."""
from unittest import TestCase
from unittest.mock import patch

from _shared_mirror import dns_propagation as dns, mail_routing as mail


DOMAIN = "mail.example.org"
OWNER = DOMAIN + "."
EXCHANGER = "mx.example.org."
SOA = dns.Record("example.org.",60,"SOA","ns.example.org. hostmaster.example.org. 1 2 3 4 5")
EMPTY = dns.Reply("noerror",authority=(SOA,))
UNKNOWN = dns.Reply("servfail")


def response(owner,kind,*values):
    return dns.Reply("noerror",answers=tuple(dns.Record(owner,60,kind,value) for value in values))


def route(mx, replies=None):
    records={(OWNER,"MX"):mx, **(replies or {})}
    with patch.object(dns,"query",side_effect=lambda address,name,kind:records.get((name,kind),EMPTY)) as calls:
        report=mail.observe(DOMAIN)
        return report,calls


class MailSyntaxTests(TestCase):
    def test_dot_atom_and_quoted_local_parts(self):
        for value in ("alice+audit@example.com", '"first@last"@example.com',
                      '"a\\\"b"@example.com', '"a b"@example.com'):
            with self.subTest(value=value):
                self.assertEqual(mail.syntax(value)["status"],"valid")
        self.assertEqual(mail.syntax("first..last@example.com")["status"],"invalid")
        self.assertEqual(mail.syntax("Name <a@example.com>")["status"],"invalid")
        self.assertEqual(mail.syntax(" leading@example.com")["status"],"invalid")

    def test_internationalized_local_and_domain(self):
        eai=mail.syntax("δοκιμή@faß.de")
        self.assertEqual(eai["status"],"valid")
        self.assertEqual(eai["domain"],"xn--fa-hia.de")
        self.assertTrue(eai["smtp_utf8_required"])
        self.assertFalse(mail.syntax("alice@faß.de")["smtp_utf8_required"])
        self.assertEqual(mail.syntax("é"*33+"@example.org")["reason"],"local_part_too_long")
        self.assertEqual(mail.syntax("\ud800@example.org")["status"],"invalid")

    def test_local_and_literal_addresses_stay_out_of_public_dns(self):
        self.assertEqual(mail.syntax("alice@local.test")["reason"],"non_public_domain")
        self.assertEqual(mail.syntax("alice@[IPv6:2001:db8::1]")["status"],"unsupported")
        self.assertEqual(mail.syntax("alice@[IPv6:fe80::1%net0]")["status"],"invalid")
        self.assertEqual(mail.syntax("alice@https://example.net")["status"],"invalid")


class MailRouteTests(TestCase):
    def test_null_mx_and_conflicting_null_mx(self):
        result,calls=route(response(OWNER,"MX","0 ."))
        self.assertEqual((result["status"],result["reason"]),("no_mail","null_mx"))
        self.assertEqual(calls.call_count,1)
        for values in (("5 .",),("0 .","10 "+EXCHANGER)):
            result,calls=route(response(OWNER,"MX",*values))
            self.assertEqual((result["status"],result["reason"]),("unknown","invalid_null_mx"))
            self.assertEqual(calls.call_count,1)

    def test_real_route_requires_a_public_address(self):
        mx=response(OWNER,"MX","10 "+EXCHANGER)
        for kind, address, family in (("A","8.8.8.8","ipv4"),("AAAA","2606:4700::1111","ipv6")):
            result,_=route(mx,{(EXCHANGER,kind):response(EXCHANGER,kind,address)})
            self.assertEqual(result["status"],"explicit_mx")
            self.assertEqual(result["address_families"],[family])
        for kind,address in (("A","10.0.0.1"),("AAAA","::ffff:8.8.8.8"),("AAAA","ff02::1")):
            result,_=route(mx,{(EXCHANGER,kind):response(EXCHANGER,kind,address)})
            self.assertEqual(result["status"],"no_route")

    def test_unavailable_or_malformed_address_evidence_keeps_coverage_partial(self):
        mx = response(OWNER, "MX", "10 " + EXCHANGER)
        valid_a = response(EXCHANGER, "A", "8.8.8.8")
        malformed = response(EXCHANGER, "AAAA", "8.8.4.4")
        for unavailable in (UNKNOWN, malformed):
            result, _ = route(mx, {(EXCHANGER, "A"): valid_a, (EXCHANGER, "AAAA"): unavailable})
            self.assertEqual((result["status"], result["coverage"]), ("explicit_mx", "partial"))
            self.assertEqual(result["address_families"], ["ipv4"])
            result, _ = route(mx, {(EXCHANGER, "AAAA"): unavailable})
            self.assertEqual((result["status"], result["coverage"]), ("unknown", "partial"))
        result, _ = route(EMPTY, {(OWNER, "A"): response(OWNER, "A", "8.8.8.8"), (OWNER, "AAAA"): UNKNOWN})
        self.assertEqual((result["status"], result["coverage"]), ("implicit_mx", "partial"))

    def test_fallback_requires_confirmed_no_mx(self):
        ipv6={(OWNER,"AAAA"):response(OWNER,"AAAA","2606:4700::1111")}
        result,_=route(EMPTY,ipv6)
        self.assertEqual(result["status"],"implicit_mx")
        self.assertEqual(result["address_families"],["ipv6"])
        for mx,expected in ((UNKNOWN,"unknown"),(dns.Reply("noerror"),"unknown"),
                            (dns.Reply("nxdomain",authority=(SOA,)),"no_route")):
            result,calls=route(mx,ipv6)
            self.assertEqual(result["status"],expected)
            self.assertEqual(calls.call_count,1)

    def test_unrelated_response_and_bad_exchanger_stay_distinct(self):
        unrelated=response("other.example.org.","MX","10 "+EXCHANGER)
        result,_=route(unrelated)
        self.assertEqual(result["status"],"unknown")
        broken,_=route(response(OWNER,"MX","10 "+EXCHANGER))
        self.assertEqual(broken["reason"],"no_usable_mx")
        unknown,_=route(response(OWNER,"MX","10 "+EXCHANGER),{(EXCHANGER,"AAAA"):UNKNOWN})
        self.assertEqual(unknown["status"],"unknown")

    def test_recipient_alias_and_exchanger_alias(self):
        alias="target.example.org."
        mx=dns.Reply("noerror",answers=(
            dns.Record(OWNER,60,"CNAME",alias),
            dns.Record(alias,60,"MX","10 "+EXCHANGER),
        ))
        result,_=route(mx,{(EXCHANGER,"A"):response(EXCHANGER,"A","8.8.8.8")})
        self.assertEqual(result["effective_domain"],alias.rstrip("."))
        self.assertEqual(result["status"],"explicit_mx")
        bad=dns.Reply("noerror",answers=(dns.Record(EXCHANGER,60,"CNAME",alias),
                                       dns.Record(alias,60,"A","8.8.8.8")))
        result,_=route(mx,{(EXCHANGER,"A"):bad})
        self.assertEqual(result["exchangers"][0]["reason"],"mx_target_is_alias")
        self.assertEqual((result["status"], result["coverage"]), ("unknown", "partial"))
        two = response(OWNER, "MX", "10 " + EXCHANGER, "20 " + alias)
        result, _ = route(two, {(EXCHANGER, "A"): bad, (alias, "A"): response(alias, "A", "8.8.8.8")})
        self.assertEqual((result["status"], result["coverage"]), ("explicit_mx", "partial"))

    def test_dig_normalizes_mixed_case_record_owners(self):
        output = (";; ANSWER SECTION:\nMail.Example.ORG. 60 IN MX 10 mx.example.org.\n\n"
                  ";; AUTHORITY SECTION:\nExample.ORG. 60 IN SOA ns.example.org. hostmaster.example.org. 1 2 3 4 5\n")
        reply = dns.Reply("noerror", answers=dns._records("ANSWER", output), authority=dns._records("AUTHORITY", output))
        self.assertEqual(mail._records(reply, OWNER, "MX")[0], "present")
        self.assertEqual(mail._records(reply, OWNER, "A")[0], "absent")

    def test_unsampled_exchangers_cannot_establish_no_route(self):
        five=response(OWNER,"MX",*(f"{i} mx{i}.example.org." for i in range(1,6)))
        result,calls=route(five)
        self.assertEqual((result["status"],result["coverage"]),("unknown","partial"))
        self.assertEqual(result["mx_record_count"],5)
        self.assertEqual(len(result["exchangers"]),4)
        self.assertEqual(calls.call_count,9)
