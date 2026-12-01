from unittest import TestCase
from unittest.mock import patch

from _shared_mirror import dns_propagation as dns


OWNER = "selector1._domainkey.example.org."
TARGET = "selector1.customer._domainkey.provider.example.net."
ZONE = "example.org."
SOA = dns.Record(ZONE,600,"SOA","ns.example.org. hostmaster.example.org. 1 2 3 4 5")


def cname(owner=OWNER,target=TARGET):
    return dns.Record(owner,120,"CNAME",target)


class CnamePropagationTests(TestCase):
    def test_normalize_dns_targets_and_accept_hosted_dkim_service_labels(self):
        actual=dns.request_values({"name":OWNER.upper().rstrip("."),"type":"CNAME","expected":TARGET.upper().rstrip(".")})
        self.assertEqual(actual,(OWNER,"CNAME",TARGET))
        if dns.idna is not None:
            _,_,target=dns.request_values({"name":OWNER,"type":"CNAME","expected":"key._domainkey.faß.de"})
            self.assertEqual(target,"key._domainkey.xn--fa-hia.de.")
        for value in (".","localhost","https://example.net",["example.net"],"bad..example.net"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                dns.request_values({"name":OWNER,"type":"CNAME","expected":value})

    def test_only_the_immediate_target_at_exact_owner_can_match(self):
        answer=dns.Reply("noerror",answers=(cname(target=TARGET.upper().rstrip(".")),
                    cname(TARGET,"final.example.net."),cname("unrelated.example.org.","another.example.net.")))
        view=dns._view("resolver",OWNER,"CNAME",TARGET,answer)
        self.assertEqual((view["status"],view["records"]),("matched",[{"value":TARGET,"ttl_seconds":120}]))
        self.assertEqual(dns._view("resolver",OWNER,"CNAME","final.example.net.",answer)["status"],"different")

    def test_dname_multiple_targets_and_contradictions_are_unknown(self):
        dname=dns.Record("_domainkey.example.org.",120,"DNAME","provider.example.net.")
        a=dns.Record(OWNER,120,"A","192.0.2.1")
        for reply, reason in (
                (dns.Reply("noerror",answers=(dname,cname())), "synthetic_cname"),
                (dns.Reply("noerror",answers=(cname(),cname(target="other.example.net."))), "multiple_cname_targets"),
                (dns.Reply("nxdomain",answers=(cname(),)), "conflicting_cname_reply"),
                (dns.Reply("noerror",answers=(cname(),a)), "conflicting_cname_reply"),
                (dns.Reply("noerror",answers=(cname(target="."),)), "invalid_record")):
            with self.subTest(reason=reason):
                view=dns._view("resolver",OWNER,"CNAME",TARGET,reply)
                self.assertEqual((view["status"],view["dns_status"]),("unknown",reason))

    def test_absence_authority_and_unavailable_dns_stay_distinct(self):
        for reply,zone,state,reason in (
                (dns.Reply("nxdomain",True,authority=(SOA,)),ZONE,"absent","nxdomain"),
                (dns.Reply("noerror",True,authority=(SOA,)),ZONE,"absent","nodata"),
                (dns.Reply("noerror",True),ZONE,"unknown","unconfirmed_absence"),
                (dns.Reply("noerror",False,answers=(cname(),)),ZONE,"unknown","not_authoritative"),
                (dns.Reply("servfail"),None,"unknown","servfail")):
            with self.subTest(reason=reason):
                view=dns._view("sample",OWNER,"CNAME",TARGET,reply,zone=zone)
                self.assertEqual((view["status"],view["dns_status"]),(state,reason))

    def test_discover_authority_from_owner_parent_without_following_cname(self):
        parent="_domainkey.example.org."
        child_soa=dns.Record(parent,600,"SOA","ns.example.org. hostmaster.example.org. 1 2 3 4 5")
        local=dns.Reply("noerror",answers=(child_soa,))
        with patch.object(dns,"query",return_value=local) as query:
            self.assertEqual(dns._source_zone("1.1.1.1",OWNER,"CNAME"),parent)
        query.assert_called_once_with("1.1.1.1",parent,"SOA")
        redirected=dns.Reply("noerror",answers=(cname(parent,target="example.org."),),authority=(SOA,))
        with patch.object(dns,"query",return_value=redirected):
            self.assertIsNone(dns._source_zone("1.1.1.1",OWNER,"CNAME"))

    def test_summary_and_existing_txt_mx_contract(self):
        view=dns._view("resolver",OWNER,"CNAME",TARGET,dns.Reply("noerror",answers=(cname(),)))
        other=dns._view("resolver",OWNER,"CNAME",TARGET,dns.Reply("noerror",answers=(cname(target="wrong.example.net."),)))
        self.assertEqual(dns._status([view],[other]),"resolver_disagreement")
        self.assertEqual(dns._status([view,other],[view]),"authoritative_disagreement")
        self.assertEqual(dns._status([{"status":"unknown"}],[view]),"inconclusive")
        txt=dns.Reply("noerror",answers=(dns.Record(OWNER,30,"TXT",'"foo" "bar"'),))
        mx=dns.Reply("noerror",answers=(dns.Record(OWNER,30,"MX","10 Mail.EXAMPLE.ORG."),))
        self.assertEqual(dns._view("resolver",OWNER,"TXT",b"foobar",txt)["records"][0]["value"],"foobar")
        self.assertEqual(dns._view("resolver",OWNER,"MX",(10,"mail.example.org."),mx)["records"][0]["value"],
                         {"priority":10,"exchange":"mail.example.org."})
        self.assertEqual(dns._view("resolver",OWNER,"TXT",b"foobar",dns.Reply("noerror",answers=(cname(),)))["dns_status"],"cname")

    def test_txt_and_mx_use_existing_soa_discovery(self):
        reply=dns.Reply("noerror",answers=(cname(),),authority=(SOA,))
        for kind in ("TXT","MX"):
            with self.subTest(kind=kind), patch.object(dns,"query",return_value=reply) as query:
                self.assertEqual(dns._source_zone("1.1.1.1",OWNER,kind),ZONE)
                query.assert_called_once_with("1.1.1.1",OWNER,"SOA")

    def test_ascii_and_punycode_work_when_optional_idna_is_unavailable(self):
        body={"name":OWNER,"type":"CNAME","expected":" key._domainkey.XN--FA-HIA.DE. "}
        with patch.object(dns,"idna",None):
            self.assertEqual(dns.request_values(body)[2],"key._domainkey.xn--fa-hia.de.")
            with self.assertRaisesRegex(ValueError,"ASCII or punycode"):
                dns.request_values({**body,"expected":"key._domainkey.faß.de"})
