// `dart test` runs hook/build.dart, which builds rust/ as the code asset.
import 'dart:convert';
import 'dart:io';

import 'package:rage/rage.dart';
import 'package:test/test.dart';

const pass = 'correct horse battery staple';
const fast = 10;

void main() {
  test('a passphrase round trip returns the plaintext, binary and armored', () async {
    for (final armor in [false, true]) {
      final ct = await Rage.encryptWithPassphrase(utf8.encode('hello'), pass, workFactor: fast, armor: armor);
      expect(latin1.decode(ct).startsWith('-----BEGIN AGE ENCRYPTED FILE-----'), armor);
      expect(utf8.decode(await Rage.decryptWithPassphrase(ct, pass)), 'hello');
    }
  });

  test('a wrong passphrase throws WrongPassphrase', () async {
    final ct = await Rage.encryptWithPassphrase([1, 2, 3], pass, workFactor: fast);
    await expectLater(
      Rage.decryptWithPassphrase(ct, 'nope'),
      throwsA(isA<RageError>().having((e) => e.kind, 'kind', RageErrorKind.wrongPassphrase)),
    );
  });

  test('a modified file throws Corrupt', () async {
    final ct = await Rage.encryptWithPassphrase(List.filled(1000, 7), pass, workFactor: fast);
    ct[ct.length - 1] ^= 1;
    await expectLater(
      Rage.decryptWithPassphrase(ct, pass),
      throwsA(isA<RageError>().having((e) => e.kind, 'kind', RageErrorKind.corrupt)),
    );
  });

  test('too much work is refused and says how much', () async {
    final ct = await Rage.encryptWithPassphrase([1], pass, workFactor: 14);
    await expectLater(
      Rage.decryptWithPassphrase(ct, pass, maxWorkFactor: 12),
      throwsA(isA<RageError>()
          .having((e) => e.kind, 'kind', RageErrorKind.excessiveWork)
          .having((e) => e.requiredWorkFactor, 'required', 14)),
    );
  });

  test('PQ keys encrypt and decrypt', () async {
    final key = await Rage.generatePq();
    expect(key.identity, startsWith('AGE-SECRET-KEY-PQ-1'));
    expect(key.recipient, startsWith('age1pq1'));
    expect(await Rage.recipientOf(key.identity), key.recipient);
    expect(await Rage.recipientOf('  ${key.identity}\n'), key.recipient);
    await expectLater(
      Rage.recipientOf(key.identity.toLowerCase()),
      throwsA(isA<RageError>().having((e) => e.kind, 'kind', RageErrorKind.invalidKey)),
    );
    await expectLater(
      Rage.encryptToRecipients(utf8.encode('x'), [key.recipient.toUpperCase()]),
      throwsA(isA<RageError>().having((e) => e.kind, 'kind', RageErrorKind.invalidKey)),
    );
    final ct = await Rage.encryptToRecipients(utf8.encode('quantum'), [' ${key.recipient}\n'], armor: true);
    expect(utf8.decode(await Rage.decryptWithIdentities(ct, [' ${key.identity}\n'])), 'quantum');
  });

  test('PQ and X25519 identities decrypt together, but recipients cannot mix', () async {
    final pq = await Rage.generatePq();
    final classic = await Rage.generateX25519();

    for (final mixed in [
      [pq.recipient, classic.recipient],
      [classic.recipient, pq.recipient],
    ]) {
      await expectLater(
        Rage.encryptToRecipients(utf8.encode('mixed'), mixed),
        throwsA(isA<RageError>().having((e) => e.kind, 'kind', RageErrorKind.invalidArgument)),
      );
    }

    final pqCt = await Rage.encryptToRecipients(utf8.encode('pq'), [pq.recipient]);
    final classicCt = await Rage.encryptToRecipients(utf8.encode('classic'), [classic.recipient]);
    await expectLater(
      Rage.decryptWithIdentities(pqCt, [classic.identity]),
      throwsA(isA<RageError>().having((e) => e.kind, 'kind', RageErrorKind.noMatchingKeys)),
    );
    await expectLater(
      Rage.decryptWithIdentities(classicCt, [pq.identity]),
      throwsA(isA<RageError>().having((e) => e.kind, 'kind', RageErrorKind.noMatchingKeys)),
    );
    final both = [classic.identity, pq.identity];
    expect(utf8.decode(await Rage.decryptWithIdentities(pqCt, both)), 'pq');
    expect(utf8.decode(await Rage.decryptWithIdentities(classicCt, both)), 'classic');
  });

  test('X25519 keys encrypt and decrypt', () async {
    final key = await Rage.generateX25519();
    expect(await Rage.recipientOf(key.identity), key.recipient);
    final ct = await Rage.encryptToRecipients(utf8.encode('hi'), [key.recipient], armor: true);
    expect(utf8.decode(await Rage.decryptWithIdentities(ct, [key.identity])), 'hi');
  });

  test('files from the Go implementation are read', () async {
    final plain = File('test/fixtures/plaintext.txt').readAsStringSync();
    for (final name in ['go_passphrase.age', 'go_passphrase_armor.age']) {
      final ct = File('test/fixtures/$name').readAsBytesSync();
      expect(utf8.decode(await Rage.decryptWithPassphrase(ct, pass)), plain, reason: name);
    }
    final key = File('test/fixtures/go_x25519.key').readAsStringSync();
    final ct = File('test/fixtures/go_x25519.age').readAsBytesSync();
    expect(utf8.decode(await Rage.decryptWithIdentities(ct, [key])), plain);
  });

  test('files stream from path to path', () async {
    final dir = Directory.systemTemp.createTempSync('rage_test');
    addTearDown(() => dir.deleteSync(recursive: true));
    final plain = File('${dir.path}/plain')..writeAsBytesSync(List.generate(2000000, (i) => i % 251));
    final enc = '${dir.path}/plain.age';
    final out = '${dir.path}/out';
    await Rage.encryptFileWithPassphrase(plain.path, enc, pass, workFactor: fast);
    await Rage.decryptFileWithPassphrase(enc, out, pass);
    expect(File(out).readAsBytesSync(), plain.readAsBytesSync());

    final pq = await Rage.generatePq();
    await Rage.encryptFileToRecipients(plain.path, enc, [pq.recipient]);
    await Rage.decryptFileWithIdentities(enc, out, [pq.identity]);
    expect(File(out).readAsBytesSync(), plain.readAsBytesSync());
  });

  test('a key with a line break inside is refused, not split', () async {
    final a = await Rage.generateX25519();
    final b = await Rage.generateX25519();
    await expectLater(
      Rage.encryptToRecipients([1], ['${a.recipient}\n${b.recipient}']),
      throwsA(isA<RageError>().having((e) => e.kind, 'kind', RageErrorKind.invalidKey)),
    );
  });

  test('an empty passphrase is an invalid argument, not a crash', () async {
    await expectLater(
      Rage.encryptWithPassphrase([1], ''),
      throwsA(isA<RageError>().having((e) => e.kind, 'kind', RageErrorKind.invalidArgument)),
    );
  });

  test('many calls in parallel each get their own answer', () async {
    final results = await Future.wait([
      for (var i = 0; i < 16; i++)
        Rage.encryptWithPassphrase([i], pass, workFactor: fast).then((ct) => Rage.decryptWithPassphrase(ct, pass)),
    ]);
    expect([for (final r in results) r.single], List.generate(16, (i) => i));
  });
}
