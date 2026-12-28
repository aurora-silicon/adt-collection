# SPDX-License-Identifier: GPL-2.0-or-later
import base64
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import unittest

from adt import ADTNodeStruct
from redact import export, public_string as rendered_ok, read_labels
from scan import value_hits

TOOLS = Path(__file__).resolve().parent
DUMP = runpy.run_path(str(TOOLS / 'adt-dump'))
OWNER = re.compile(r'\bexampleperson\b', re.I)


def property_bytes(name, value, template=False):
    return {'name': name, 'size': len(value) | (0x80000000 if template else 0), 'value': value}


def node(name, props=(), children=()):
    props = [property_bytes('name', name.encode('ascii') + b'\0'), *props]
    return {'property_count': len(props), 'child_count': len(children),
            'properties': props, 'children': list(children)}


def fixture(sensitive=()):
    chosen = node('chosen', [property_bytes('system-firmware-version', b'mBoot-20457.41.3\0'),
                             property_bytes('chip-id', (0x6050).to_bytes(4, 'little'))])
    root = node('device-tree', [property_bytes('target-type', b'K114s\0'), *sensitive], [chosen])
    return ADTNodeStruct.build(root)


class RedactionTests(unittest.TestCase):
    def setUp(self):
        self.labels = read_labels(TOOLS / 'labels.tsv')

    def test_binary_values_are_zeroed_without_removing_properties(self):
        name = 'exampleperson'
        values = [b'ABC123DE45\0', bytes.fromhex('021234567890'), name.encode(),
                  name.encode('utf-16le'), name.encode('utf-16be'), name.encode('utf-32le'),
                  name.encode().hex().encode(), base64.b64encode(name.encode())]
        props = [property_bytes('serial-number', values[0]),
                 property_bytes('local-mac-address', values[1])]
        props.extend(property_bytes(f'UnusedStringProperty{i}', value)
                     for i, value in enumerate(values[2:]))
        props.append(property_bytes('config-number', b'syscfg/CFG#/0x40,private\0', True))
        rendered = export(fixture(props), self.labels, OWNER)
        for prop, value in zip(props, values, strict=False):
            self.assertIn(f"{prop['name']} = zeroes({len(value):#x})", rendered)
        self.assertIn('config-number = << syscfg/CFG#/0x40,zeroes/0x40 >>', rendered)
        self.assertIn('target-type = K114s', rendered)
        self.assertFalse(list(DUMP['document_hits'](rendered, self.labels, OWNER)))

    def test_bring_up_properties_are_kept_and_unit_identifiers_stay_zeroed(self):
        word = (3).to_bytes(4, 'little')
        words = b''.join(i.to_bytes(4, 'little') for i in range(8))
        kept = {
            'wdt-version': word, 'dp-switch-parent': word, 'dp-switch-dfp-endpoint': word,
            'dp-switch-ufp-endpoint': word, 'dp-switch-dfp-port': word, 'ufp-count': word,
            'supports-aux-only': word, 'transport-type': word, 'transport-tunneled': word,
            'hpm-class-type': word, 'port-number': word, 'aod': word * 2,
            'portmap': words, 'port-defaults': words,
        }
        props = [property_bytes(key, value) for key, value in kept.items()]
        props.append(property_bytes('compatible-device-fallback', b'Mac16,13\0'))
        props.append(property_bytes('port-location', b'Back-Left\0'))
        secrets = {
            'ecid': bytes(range(1, 9)), 'nonce': bytes(range(32)), 'unique-chip-id': bytes(8),
            'serial-number': b'ABC123DE45\0', 'mlb-serial-number': b'ABC123DE45FGHJKLM\0',
            'system-id': bytes(range(16)), 'local-mac-address': bytes.fromhex('021234567890'),
            'primary-calibration-matrix': bytes(range(36)),
            'boot-manifest-hash': bytes(range(48)),
        }
        props += [property_bytes(key, value) for key, value in secrets.items()]
        hidden = [property_bytes(key, value) for key, value in secrets.items()]
        hidden.append(property_bytes('compatible-device-fallback', b'Mac16,13\0'))
        hidden.append(property_bytes('port-location', b'ExamplePerson desk\0'))
        chosen = node('chosen', [property_bytes('boot-manifest-hash', bytes(range(48))),
                                 property_bytes('nonce', bytes(range(32)))])
        tree = node('device-tree', [], [node('arm-io', props, [node('hpm', hidden)]), chosen])
        rendered = export(ADTNodeStruct.build(tree), self.labels, OWNER)
        for key in kept:
            self.assertRegex(rendered, rf'\n\s+{re.escape(key)} = (?!zeroes)\S', key)
        self.assertIn('compatible-device-fallback = Mac16,13', rendered)
        self.assertIn('port-location = Back-Left', rendered)
        for key, value in secrets.items():
            name = re.escape(key) if key in self.labels['K'] else r'redacted-property-\d+'
            self.assertRegex(rendered, rf'\n\s+{name} = zeroes\({len(value):#x}\)\n', key)
            self.assertNotIn(value.hex(), rendered, key)
        # Under an unapproved node nothing is kept, and free-text locations never are.
        self.assertEqual(rendered.count('compatible-device-fallback = Mac16,13'), 1)
        self.assertEqual(rendered.count('port-location = Back-Left'), 1)
        self.assertIn('= zeroes(0x13)', rendered)
        self.assertNotIn('ExamplePerson', rendered)
        for secret in (bytes(range(32)).hex(), bytes(range(48)).hex(), 'ABC123DE45'):
            self.assertNotIn(secret, rendered)
        self.assertFalse(list(DUMP['document_hits'](rendered, self.labels, OWNER)))

    def test_j813_shaped_bring_up_payloads_under_approved_nodes(self):
        def strings(*names):
            return b''.join(n.encode() + b'\0' for n in names)

        dfp = strings('atc0', 'atc1', 'atc2', 'atc3', 'lpdptx', 'dptx')
        ufp = strings('dispext0', 'dispext1', 'dispext2', 'dispext3', 'scodec0', 'aux0', 'aux1')
        self.assertEqual((len(dfp), len(ufp)), (32, 54))
        aod = bytes.fromhex('4f0000002f311304')
        crossbar = node('display-crossbar0', [property_bytes('dfp-endpoints', dfp),
                                              property_bytes('ufp-endpoints', ufp)])
        hpm = node('hpm0', [property_bytes('port-location', b'left-front\0'),
                            property_bytes('aod', aod),
                            property_bytes('compatible-device-fallback', b'Mac16,13\0')])
        hpm_rear = node('acio0', [property_bytes('port-location', b'left-rear\0')])
        wdt = node('wdt', [property_bytes('wdt-version', (3).to_bytes(4, 'little'))])
        # Free text is refused by PORT_LOCATION itself inside an approved node.
        free = node('hpm0', [property_bytes('port-location', b'ExamplePerson desk\0')])
        product = node('product', [property_bytes('compatible-device-fallback', b'J813AP\0')])
        tree = node('device-tree', [], [crossbar, hpm, hpm_rear, wdt, free, product])
        rendered = export(ADTNodeStruct.build(tree), self.labels, OWNER)
        self.assertIn('dfp-endpoints = [atc0, atc1, atc2, atc3, lpdptx, dptx]', rendered)
        self.assertIn('ufp-endpoints = [dispext0, dispext1, dispext2, dispext3, scodec0, aux0, aux1]',
                      rendered)
        self.assertIn('port-location = left-front', rendered)
        self.assertIn('port-location = left-rear', rendered)
        self.assertIn('aod = [79, 68366639]', rendered)
        self.assertIn('compatible-device-fallback = Mac16,13', rendered)
        self.assertNotIn('compatible-device-fallback = J813AP', rendered)
        self.assertIn('port-location = zeroes(0x13)', rendered)
        self.assertNotIn('ExamplePerson', rendered)
        self.assertFalse(list(DUMP['document_hits'](rendered, self.labels, OWNER)))
        for key, value in (('dfp-endpoints', '[atc0, atc1, atc2, atc3, lpdptx, dptx]'),
                           ('aod', '[79, 68366639]'), ('port-location', 'left-front'),
                           ('compatible-device-fallback', 'Mac16,13')):
            self.assertFalse(value_hits(key, value, OWNER), key)
        for location in (b'Front-Left', b'right-rear', b'Top/Back', b'USBC 2', b'Left Side'):
            self.assertTrue(rendered_ok('port-location', location + b'\0', self.labels), location)
        for location in (b'ExamplePerson desk', b'jasons-mbp', b'kitchen', b'front\nleft'):
            self.assertFalse(rendered_ok('port-location', location + b'\0', self.labels), location)
        for bad in (b'Atc0\0', b'atc 0\0', b'a@b\0', b'dptx\0\0x\0', b'abcdefghijklmnopqrstuvwxy\0'):
            self.assertFalse(rendered_ok('dfp-endpoints', bad, self.labels), bad)
        self.assertFalse(rendered_ok('compatible-device-fallback', b'J813AP\0', self.labels))

    def test_scanner_finds_plain_and_encoded_identifiers(self):
        for token in ('ABC123DE45', '021234567890', 'abcdefabcdefabcd',
                      '11111111-2222-4333-8444-555555555555', 'hello@example.test',
                      'mbp', 'k114s', 'j616s', 'exampleperson'):
            for encoded in (token, token.encode().hex(), token.encode('utf-16be').hex(),
                            base64.b64encode(token.encode('utf-16le')).decode()):
                with self.subTest(token=token, encoded=encoded):
                    self.assertTrue(value_hits('unknown', encoded, OWNER))

    def test_history_gate_rejects_a_leak_removed_at_the_head(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)

            def git(*args):
                return subprocess.check_output(
                    ['git', '-c', 'user.name=Test', '-c', 'user.email=test@example.test', *args],
                    cwd=repo, stderr=subprocess.STDOUT, text=True).strip()

            git('init', '-b', 'main')
            git('commit', '--allow-empty', '-m', 'base')
            base = git('rev-parse', 'HEAD')
            relative = DUMP['write_dump'](fixture(), repo, None, self.labels, OWNER)
            artifact = repo / relative
            clean = artifact.read_text()
            artifact.write_text(clean.replace('target-type = K114s',
                                              'target-type = K114s\n    serial-number = ABC123DE45'))
            git('add', '--', str(relative))
            git('commit', '-m', 'unclean')
            artifact.write_text(clean)
            git('add', '--', str(relative))
            git('commit', '-m', 'clean')
            bad = subprocess.run([sys.executable, str(TOOLS / 'check-history.py'),
                                  base, git('rev-parse', 'HEAD')],
                                 cwd=repo, capture_output=True, text=True)
            self.assertEqual(bad.returncode, 1, bad.stderr)
            self.assertIn('private property has a value', bad.stdout)
            git('switch', '--detach', base)
            DUMP['write_dump'](fixture(), repo, None, self.labels, OWNER)
            git('add', '--', str(relative))
            git('commit', '-m', 'verified')
            good = subprocess.run([sys.executable, str(TOOLS / 'check-history.py'),
                                   base, git('rev-parse', 'HEAD')],
                                  cwd=repo, capture_output=True, text=True)
            self.assertEqual(good.returncode, 0, good.stdout + good.stderr)

    def test_exact_output_path_and_policy_check(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            relative = DUMP['write_dump'](fixture(), parent, None, self.labels, OWNER)
            self.assertEqual(relative, Path('live/27.2/t6050-k114s.txt'))
            self.assertTrue(DUMP['verify_path'](parent / relative, self.labels, OWNER))
            text = (parent / relative).read_text()
            self.assertIn('system-firmware-version = ', text)
            self.assertNotIn('system-firmware-version = zeroes', text)
            wrong_version = ('27.0', 't6050', 'k114s')
            self.assertTrue(any(reason == 'loader firmware disagrees with the version directory'
                                for _, reason in DUMP['document_hits'](text, self.labels, OWNER,
                                                                       wrong_version)))
            altered = text.replace('target-type = K114s', 'target-type = K114s\n    config-number = 12345')
            self.assertTrue(list(DUMP['document_hits'](altered, self.labels, OWNER)))
            with self.assertRaises(FileExistsError):
                DUMP['write_dump'](fixture(), parent, None, self.labels, OWNER)

    def test_computed_tree_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            marked = fixture([property_bytes('aurora,synthetic', b'for checks only\0')])
            for restore_version in (None, '27.2'):
                with self.assertRaisesRegex(ValueError, 'computed tree'):
                    DUMP['write_dump'](marked, Path(temp), restore_version, self.labels, OWNER)
            self.assertEqual(list(Path(temp).iterdir()), [])


if __name__ == '__main__':
    unittest.main()
