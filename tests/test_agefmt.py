import importlib.util
import io
import os
import unittest

from many_noah import agefmt as age


def seal(recipients, data):
    out = io.BytesIO()
    age.encrypt_stream([age.parse_recipient(r) for r in recipients], io.BytesIO(data), out)
    return out.getvalue()


def open_(identity, sealed):
    out = io.BytesIO()
    age.decrypt_stream(age.parse_identities(identity), io.BytesIO(sealed), out)
    return out.getvalue()


class AgeFormatTests(unittest.TestCase):
    def setUp(self):
        self.identity, self.recipient = age.generate_identity()

    def test_round_trip_at_chunk_boundaries(self):
        for size in (0, 1, age.CHUNK - 1, age.CHUNK, age.CHUNK + 1, 3 * age.CHUNK):
            data = os.urandom(size)
            sealed = seal([self.recipient], data)
            self.assertTrue(sealed.startswith(b"age-encryption.org/v1\n-> X25519 "))
            self.assertEqual(open_(self.identity, sealed), data, size)

    def test_key_strings_are_canonical_bech32(self):
        self.assertTrue(self.recipient.startswith("age1"))
        self.assertTrue(self.identity.startswith("AGE-SECRET-KEY-1"))
        private = age.parse_identities(self.identity)[0]
        self.assertEqual(age.recipient_string(private.public_key()), self.recipient)
        flipped = self.recipient[:-1] + ("q" if self.recipient[-1] != "q" else "p")
        for bad in (flipped, self.recipient.upper(), "age1", self.recipient[:5] + self.recipient[5:].upper(), self.identity):
            with self.assertRaises(age.AgeError, msg=bad[:8]):
                age.parse_recipient(bad)
        for bad in (self.identity.lower(), self.identity[:-1] + "Q", self.recipient):
            with self.assertRaises(age.AgeError, msg=bad[:8]):
                age.parse_identities(bad)

    def test_wrong_identity_and_tampering_are_refused(self):
        data = os.urandom(age.CHUNK + 10)
        sealed = seal([self.recipient], data)
        other, _ = age.generate_identity()
        with self.assertRaises(age.AgeError):
            open_(other, sealed)
        header_end = sealed.index(b"\n---") + 1
        for position in (5, header_end + 6, len(sealed) - 1, len(sealed) - age.CHUNK):
            damaged = bytearray(sealed)
            damaged[position] ^= 1
            with self.assertRaises(age.AgeError, msg=position):
                open_(self.identity, bytes(damaged))
        for cut in (len(sealed) - 1, len(sealed) - 20, header_end + 30):
            with self.assertRaises(age.AgeError, msg=cut):
                open_(self.identity, sealed[:cut])
        with self.assertRaises(age.AgeError):
            open_(self.identity, sealed + b"x")

    def test_final_full_chunk_cannot_be_dropped_or_extended(self):
        data = os.urandom(2 * age.CHUNK)
        sealed = seal([self.recipient], data)
        block = age.CHUNK + age.TAG
        with self.assertRaises(age.AgeError):
            open_(self.identity, sealed[:-block])
        with self.assertRaises(age.AgeError):
            open_(self.identity, sealed + sealed[-block:])

    def test_multiple_recipients_and_unknown_stanzas(self):
        second, second_recipient = age.generate_identity()
        sealed = seal([self.recipient, second_recipient], b"shared")
        self.assertEqual(open_(second, sealed), b"shared")
        # A stanza of an unknown type changes the authenticated header.
        lines = sealed.split(b"\n")
        grease = lines[:1] + [b"-> grease-x a", b""] + lines[1:]
        with self.assertRaises(age.AgeError):
            open_(self.identity, b"\n".join(grease))

    def test_identity_file_comments(self):
        text = "# created: synthetic\n# public key: %s\n%s\n" % (self.recipient, self.identity)
        self.assertEqual(len(age.parse_identities(text)), 1)
        with self.assertRaises(age.AgeError):
            age.parse_identities("# only a comment\n")


@unittest.skipUnless(importlib.util.find_spec("pyrage"), "pyrage reference implementation not installed")
class ReferenceInteropTests(unittest.TestCase):
    """Run with `uv run --with pyrage python -m unittest tests.test_agefmt`."""

    def test_reference_opens_noah_files_and_noah_opens_reference_files(self):
        import pyrage
        identity, recipient = age.generate_identity()
        ref_identity = pyrage.x25519.Identity.from_str(identity)
        ref_recipient = pyrage.x25519.Recipient.from_str(recipient)
        self.assertEqual(str(ref_identity.to_public()), recipient)
        for size in (0, 1, age.CHUNK, age.CHUNK + 1, 5 * age.CHUNK - 3):
            data = os.urandom(size)
            self.assertEqual(pyrage.decrypt(seal([recipient], data), [ref_identity]), data, size)
            self.assertEqual(open_(identity, pyrage.encrypt(data, [ref_recipient])), data, size)
        generated = pyrage.x25519.Identity.generate()
        self.assertEqual(age.recipient_string(age.parse_identities(str(generated))[0].public_key()),
                         str(generated.to_public()))


if __name__ == "__main__":
    unittest.main()
