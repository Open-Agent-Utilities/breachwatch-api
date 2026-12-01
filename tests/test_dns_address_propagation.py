from unittest import TestCase
from unittest.mock import patch

from _shared_mirror import dns_propagation as dns


OWNER = "shop.example.org."
TARGET = "cdn.example.net."
ZONE = "example.org."
SOA = dns.Record(ZONE,600,"SOA","ns.example.org. hostmaster.example.org. 1 2 3 4 5")


def record(kind,value,owner=OWNER,ttl=120):
    return dns.Record(owner,ttl,kind,value)


class AddressPropagationTests(TestCase):
    def test_validate_one_literal_in_the_requested_family(self):
        for kind, raw, expected in (("A"," 192.0.2.10 ","192.0.2.10"),
                                    ("AAAA","2001:0DB8:0:0:0:0:0:10","2001:db8::10")):
            self.assertEqual(dns.request_values({"name":OWNER,"type":kind,"expected":raw}),
                             (OWNER,kind,expected))
        for kind, value in (("A","2001:db8::10"),("AAAA","192.0.2.10"),("A","192.0.2.10/24"),
                            ("AAAA","fe80::1%net0"),("AAAA","[2001:db8::1]"),("A",123),
                            ("A","192.0.02.10"),("A","192.0.2.10,192.0.2.11"),([],"192.0.2.10")):
            with self.subTest(kind=kind,value=value), self.assertRaises(ValueError):
                dns.request_values({"name":OWNER,"type":kind,"expected":value})

    def test_canonicalize_ipv6_and_match_one_address_among_many(self):
        reply=dns.Reply("noerror",answers=(record("AAAA","2001:0DB8:0:0:0:0:0:10",ttl=60),
                        record("AAAA","2001:db8::20"),record("A","192.0.2.1"),
                        record("AAAA","2001:db8::30",owner=TARGET)))
        matched=dns._view("resolver",OWNER,"AAAA","2001:db8::10",reply)
        self.assertEqual(matched["status"],"matched")
        self.assertEqual(matched["records"],[{"value":"2001:db8::10","ttl_seconds":60},
                                            {"value":"2001:db8::20","ttl_seconds":120}])
        self.assertEqual(dns._view("resolver",OWNER,"AAAA","2001:db8::30",reply)["status"],"different")

    def test_alias_target_addresses_do_not_match_the_owner(self):
        alias=record("CNAME",TARGET)
        target=record("A","192.0.2.10",owner=TARGET)
        view=dns._view("resolver",OWNER,"A","192.0.2.10",dns.Reply("noerror",answers=(alias,target)))
        self.assertEqual((view["status"],view["dns_status"],view["records"]),("absent","cname",[]))
        dname=record("DNAME",TARGET,owner=ZONE)
        synthetic=dns._view("resolver",OWNER,"A","192.0.2.10",dns.Reply("noerror",answers=(dname,alias,target)))
        self.assertEqual((synthetic["status"],synthetic["dns_status"]),("unknown","synthetic_cname"))

    def test_invalid_or_contradictory_evidence_does_not_match(self):
        direct=record("A","192.0.2.10")
        for reply, reason in (
                (dns.Reply("noerror",answers=(direct,record("A","2001:db8::10"))),"invalid_record"),
                (dns.Reply("noerror",answers=(direct,record("CNAME",TARGET))),"conflicting_address_reply"),
                (dns.Reply("nxdomain",answers=(direct,)),"conflicting_address_reply"),
                (dns.Reply("servfail"),"servfail")):
            with self.subTest(reason=reason):
                view=dns._view("resolver",OWNER,"A","192.0.2.10",reply)
                self.assertEqual((view["status"],view["dns_status"]),("unknown",reason))
        confirmed=dns._view("resolver",OWNER,"AAAA","2001:db8::1",dns.Reply("noerror",authority=(SOA,)))
        self.assertEqual((confirmed["status"],confirmed["dns_status"]),("absent","nodata"))

    def test_address_authority_keeps_a_zone_apex_and_rejects_alias_followed_soa(self):
        local=dns.Reply("noerror",answers=(SOA,))
        with patch.object(dns,"query",return_value=local) as query:
            self.assertEqual(dns._source_zone("1.1.1.1",ZONE,"A"),ZONE)
            query.assert_called_once_with("1.1.1.1",ZONE,"SOA")
        followed=dns.Reply("noerror",answers=(record("CNAME",TARGET),),authority=(SOA,))
        with patch.object(dns,"query",side_effect=[followed,local]) as query:
            self.assertEqual(dns._source_zone("1.1.1.1",OWNER,"AAAA"),ZONE)
            self.assertEqual([call.args[1] for call in query.call_args_list],[OWNER,ZONE])
