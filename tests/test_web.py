import unittest

from pqc_doctor import web


class T(unittest.TestCase):
    def test_policy_blocks(self):
        p = web.Policy(["192.168.1.0/24"])
        for ip in ("127.0.0.1", "169.254.169.254", "10.0.0.1", "::1", "fe80::1", "0.0.0.0", "224.0.0.1", "::ffff:127.0.0.1", "100.64.0.1"):
            self.assertIsNotNone(p.check_ip(ip), ip)
        for ip in ("192.168.1.10", "1.1.1.1", "2606:4700::1111"):
            self.assertIsNone(p.check_ip(ip), ip)

    def test_port_whitelist(self):
        p = web.Policy([])
        with self.assertRaises(ValueError):
            p.resolve("1.1.1.1", 25)

    def test_limiter(self):
        lim = web.Limiter(3)
        self.assertEqual([lim.allow("a") for _ in range(4)], [True, True, True, False])
        self.assertTrue(lim.allow("b"))


if __name__ == "__main__":
    unittest.main()
