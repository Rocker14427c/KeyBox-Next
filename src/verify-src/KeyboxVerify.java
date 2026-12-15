// KeyBox — on-device keybox verifier (pure Java, runs under app_process or any JVM).
// Author: Rocker14427c 😋
//
// Usage: java|app_process KeyboxVerify <keybox.xml>
//
// Real checks performed per <Key> block (ecdsa / rsa):
//   * every PEM certificate parses as X.509
//   * every certificate's signature verifies against the NEXT certificate's public key
//     (genuine cryptographic verification — not a text heuristic)
//   * leaf notBefore / notAfter read from the certificate itself
//   * leaf serial (hex + decimal), root SHA-256 and root subject
//   * whether the root is the AOSP *software* attestation root
//   * whether the embedded private key mathematically matches the leaf public key
//     (sign a random challenge with the private key, verify with the leaf cert)
//
// Output: one line per key, prefixed "K ", key=value pairs:
//   K alg=ecdsa certs=4 sig=1 anchor=1 kmatch=1 nbf=... naf=... serial=HEX serialdec=DEC root=SHASUB rootsub=<hex-encoded subject>
// plus a final "OK 1" / "FAIL <reason>" line. No Android APIs used, so the same
// class file runs on a desktop JVM for testing.

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class KeyboxVerify {

    private static final Pattern KEY_BLOCK =
        Pattern.compile("<Key\\s+algorithm=\"([^\"]+)\">([\\s\\S]*?)</Key>");
    private static final Pattern PEM_CERT = Pattern.compile(
        "-----BEGIN CERTIFICATE-----([\\s\\S]*?)-----END CERTIFICATE-----");
    private static final Pattern PEM_PRIV = Pattern.compile(
        "-----BEGIN ([A-Z ]*PRIVATE KEY)-----([\\s\\S]*?)-----END \\1-----");

    // DER prefixes for wrapping PKCS#1 / SEC1 keys into PKCS#8
    private static final byte[] RSA_ALG_ID = {
        0x30, 0x0d, 0x06, 0x09, 0x2a, (byte) 0x86, 0x48, (byte) 0x86,
        (byte) 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00
    };
    private static final byte[] EC_ALG_PREFIX = {
        0x30, 0x00, 0x06, 0x07, 0x2a, (byte) 0x86, 0x48, (byte) 0xce,
        0x3d, 0x02, 0x01
    }; // 1.2.840.10045.2.1 (id-ecPublicKey) + curve OID appended

    public static void main(String[] args) throws Exception {
        System.setProperty("java.awt.headless", "true");
        if (args.length < 1) { System.out.println("FAIL usage"); return; }
        byte[] raw;
        try {
            raw = readAll(new File(args[0]));
        } catch (Exception e) { System.out.println("FAIL read"); return; }
        String xml = new String(raw, StandardCharsets.UTF_8);
        // YuriKey embeds HTML comments INSIDE the PEM base64 (<!--https://t.me/...-->)
        // — strip them before any PEM matching.
        xml = xml.replaceAll("<!--[\\s\\S]*?-->", "");
        if (xml.indexOf("AndroidAttestation") < 0 && xml.indexOf("<Keybox") < 0) {
            System.out.println("FAIL not_keybox");
            return;
        }
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        Matcher km = KEY_BLOCK.matcher(xml);
        int keys = 0, goodKeys = 0;
        StringBuilder out = new StringBuilder();
        while (km.find()) {
            keys++;
            String alg = km.group(1).toLowerCase();
            String body = km.group(2);
            String line;
            try {
                line = verifyKey(cf, alg, body);
            } catch (Exception e) {
                line = "K alg=" + alg + " sig=0 err=" + e.getClass().getSimpleName();
            }
            out.append(line).append('\n');
            if (line.contains(" sig=1 ")) goodKeys++;
        }
        if (keys == 0) { System.out.println("FAIL no_keys"); return; }
        System.out.print(out);
        System.out.println(goodKeys > 0 ? "OK " + goodKeys + "/" + keys : "FAIL no_valid_key");
    }

    private static String verifyKey(CertificateFactory cf, String alg, String body) throws Exception {
        List<X509Certificate> certs = new ArrayList<>();
        Matcher cm = PEM_CERT.matcher(body);
        int bad = 0;
        while (cm.find()) {
            byte[] der = base64(cfgB64(cm.group(1)));
            if (der == null) { bad++; continue; }
            der = trimDer(der);
            try {
                X509Certificate x = (X509Certificate) cf.generateCertificate(new java.io.ByteArrayInputStream(der));
                if (x != null) certs.add(x); else bad++;
            } catch (Throwable t) { bad++; }
        }
        if (bad > 0 && certs.isEmpty()) return "K alg=" + alg + " sig=0 err=bad_certs";
        if (bad > 0) return "K alg=" + alg + " sig=0 err=bad_certs_" + bad;
        if (certs.isEmpty()) return "K alg=" + alg + " sig=0 err=no_certs";

        // ---- chain signature verification (leaf -> ... -> top) ----
        int sigOk = 1;
        int links = 0;
        for (int i = 0; i + 1 < certs.size(); i++) {
            links++;
            try {
                certs.get(i).verify(certs.get(i + 1).getPublicKey());
            } catch (Exception e) {
                sigOk = 0;
            }
        }
        // top certificate: self-signed?
        X509Certificate top = certs.get(certs.size() - 1);
        boolean selfSigned = false;
        try {
            top.verify(top.getPublicKey());
            selfSigned = true;
        } catch (Exception ignored) { }
        // anchor: top must be self-signed (chain reaches a root)
        int anchor = selfSigned ? 1 : 0;

        X509Certificate leaf = certs.get(0);
        BigInteger serial = leaf.getSerialNumber();
        String serialHex = serial.toString(16).toLowerCase();
        if (serialHex.startsWith("-")) serialHex = serialHex.substring(1);
        String serialDec = serial.toString(10);

        long nbf = leaf.getNotBefore().getTime() / 1000L;
        long naf = leaf.getNotAfter().getTime() / 1000L;

        // earliest expiry across non-root certs (what hurts first)
        long minNaf = naf;
        for (int i = 0; i + 1 < certs.size(); i++) {
            long t = certs.get(i).getNotAfter().getTime() / 1000L;
            if (t < minNaf) minNaf = t;
        }

        String subj = top.getSubjectX500Principal().getName();
        String sw = (subj.contains("Software Attestation") || subj.contains("Android Keystore Software")
                     || top.getSubjectX500Principal().getName().contains("Software"))
                    ? "1" : "0";

        byte[] rootDer = top.getEncoded();
        String rootSha = hex(sha256(rootDer));
        String rootSubHex = hex(subj.getBytes(StandardCharsets.UTF_8));

        // ---- private key matches leaf public key? ----
        String kmatch = "0";
        Matcher pm = PEM_PRIV.matcher(body);
        if (pm.find()) {
            String kind = pm.group(1).trim();      // "EC PRIVATE KEY", "RSA PRIVATE KEY", "PRIVATE KEY"
            byte[] keyDer = base64(cfgB64(pm.group(2)));
            kmatch = keyMatch(kind, keyDer, leaf.getPublicKey(), alg);
        }

        return "K alg=" + alg + " certs=" + certs.size() + " links=" + links
             + " sig=" + sigOk + " anchor=" + anchor + " kmatch=" + kmatch + " sw=" + sw
             + " nbf=" + nbf + " naf=" + naf + " minnaf=" + minNaf
             + " serial=" + serialHex + " serialdec=" + serialDec
             + " root=" + rootSha + " rootsub=" + rootSubHex;
    }

    private static String keyMatch(String kind, byte[] keyDer, PublicKey leafPub, String alg) {
        try {
            PrivateKey priv;
            String keyAlg;
            if (kind.equals("EC PRIVATE KEY")) {
                keyAlg = "EC";
                priv = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(pkcs8FromSec1(keyDer)));
            } else if (kind.equals("RSA PRIVATE KEY")) {
                keyAlg = "RSA";
                priv = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(pkcs8FromPkcs1(keyDer)));
            } else { // generic PKCS#8 PRIVATE KEY
                keyAlg = alg.startsWith("rsa") ? "RSA" : "EC";
                priv = KeyFactory.getInstance(keyAlg).generatePrivate(new PKCS8EncodedKeySpec(keyDer));
            }
            byte[] msg = new byte[32];
            new SecureRandom().nextBytes(msg);
            String sigAlg = keyAlg.equals("RSA") ? "SHA256withRSA" : "SHA256withECDSA";
            Signature s = Signature.getInstance(sigAlg);
            s.initSign(priv);
            s.update(msg);
            byte[] sig = s.sign();
            Signature v = Signature.getInstance(sigAlg);
            v.initVerify(leafPub);
            v.update(msg);
            return v.verify(sig) ? "1" : "0";
        } catch (Throwable t) {
            return "0";
        }
    }

    // Wrap a SEC1 ECPrivateKey into PKCS#8 PrivateKeyInfo.
    // SEC1: SEQUENCE { version, privateKey OCTET STRING, [0] parameters (OID, optional), [1] publicKey }
    private static byte[] pkcs8FromSec1(byte[] sec1) {
        byte[] curveOidTlv = null;
        int pos = 0;
        if (sec1.length > 4 && (sec1[0] & 0xff) == 0x30) {
            int[] hdr = derHeader(sec1, 0);
            pos = hdr[0];
            int end = hdr[0] + hdr[1];
            int p = pos;
            while (p < end && p + 2 <= sec1.length) {
                int[] h = derHeader(sec1, p);
                int tag = sec1[p] & 0xff;
                if (tag == 0xa0) { // [0] parameters — re-encode as plain OID
                    int inner = h[0];
                    int[] ih = derHeader(sec1, inner);
                    curveOidTlv = slice(sec1, inner, ih[0] + ih[1] - inner);
                    break;
                }
                p = h[0] + h[1];
            }
        }
        if (curveOidTlv == null) { // default prime256v1 1.2.840.10045.3.1.7
            curveOidTlv = new byte[] { 0x06, 0x08, 0x2a, (byte) 0x86, 0x48, (byte) 0xce,
                                       0x3d, 0x03, 0x01, 0x07 };
        }
        // AlgorithmIdentifier = SEQUENCE { id-ecPublicKey OID, curveOidTlv }
        byte[] ecPubOid = { 0x06, 0x07, 0x2a, (byte) 0x86, 0x48, (byte) 0xce,
                            0x3d, 0x02, 0x01 };
        byte[] algId = derWrap(0x30, concat(ecPubOid, curveOidTlv));
        return derWrap(0x30, concat(derWrap(0x02, new byte[] { 0x00 }),
                                    concat(algId, derWrap(0x04, sec1))));
    }

    // Wrap a PKCS#1 RSAPrivateKey into PKCS#8 PrivateKeyInfo.
    private static byte[] pkcs8FromPkcs1(byte[] pkcs1) {
        return derWrap(0x30, concat(derWrap(0x02, new byte[] { 0x00 }),
                                    concat(RSA_ALG_ID, derWrap(0x04, pkcs1))));
    }

    // ---- minimal DER helpers ----
    // returns {contentStart, contentLen}
    private static int[] derHeader(byte[] d, int off) {
        int p = off + 1;
        int len = d[p++] & 0xff;
        if (len >= 128) {
            int n = len - 128;
            len = 0;
            for (int i = 0; i < n; i++) len = (len << 8) | (d[p++] & 0xff);
        }
        return new int[] { p, len };
    }

    private static byte[] derWrap(int tag, byte[] content) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(tag);
        int len = content.length;
        if (len < 128) {
            o.write(len);
        } else if (len < 256) {
            o.write(0x81); o.write(len);
        } else if (len < 65536) {
            o.write(0x82); o.write((len >> 8) & 0xff); o.write(len & 0xff);
        } else {
            o.write(0x83); o.write((len >> 16) & 0xff);
            o.write((len >> 8) & 0xff); o.write(len & 0xff);
        }
        o.write(content, 0, content.length);
        return o.toByteArray();
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] r = new byte[a.length + b.length];
        System.arraycopy(a, 0, r, 0, a.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }

    private static byte[] slice(byte[] d, int off, int len) {
        byte[] r = new byte[len];
        System.arraycopy(d, off, r, 0, len);
        return r;
    }

    // ---- misc ----
    private static String cfgB64(String s) {
        // Strip junk + any existing padding, then pad correctly. Some community
        // keyboxes ship base64 whose padding is wrong (e.g. 830 chars ending in
        // "==") — java.util.Base64 is strict and would reject those outright.
        String t = s.replaceAll("[^A-Za-z0-9+/]", "");
        int r = t.length() % 4;
        if (r == 2) t = t + "==";
        else if (r == 3) t = t + "=";
        else if (r == 1) t = t + "A"; // salvage one stray char
        return t;
    }

    private static byte[] base64(String s) {
        try {
            return Base64.getDecoder().decode(s);
        } catch (Throwable t) {
            // android.util.Base64 (API 8+) via reflection so this compiles on a desktop JVM
            try {
                Class<?> c = Class.forName("android.util.Base64");
                Object r = c.getMethod("decode", String.class, int.class).invoke(null, s, 0);
                return (byte[]) r;
            } catch (Throwable t2) {
                return null;
            }
        }
    }

    // Trim trailing garbage after the outermost DER SEQUENCE (some community
    // keyboxes have junk appended to one certificate; Core java rejects them,
    // though Android's conscrypt parses up to the SEQUENCE length).
    private static byte[] trimDer(byte[] d) {
        try {
            if (d.length < 4 || (d[0] & 0xff) != 0x30) return d;
            int[] h = derHeader(d, 0);
            int end = h[0] + h[1];
            if (end > 0 && end < d.length) {
                byte[] t = new byte[end];
                System.arraycopy(d, 0, t, 0, end);
                return t;
            }
        } catch (Throwable ignored) { }
        return d;
    }

    private static byte[] readAll(File f) throws Exception {
        FileInputStream in = new FileInputStream(f);
        try {
            ByteArrayOutputStream o = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) o.write(buf, 0, n);
            return o.toByteArray();
        } finally { in.close(); }
    }

    private static byte[] sha256(byte[] d) throws Exception {
        return java.security.MessageDigest.getInstance("SHA-256").digest(d);
    }

    private static String hex(byte[] b) {
        StringBuilder s = new StringBuilder(b.length * 2);
        for (byte x : b) {
            s.append(Character.forDigit((x >> 4) & 0xf, 16));
            s.append(Character.forDigit(x & 0xf, 16));
        }
        return s.toString();
    }
}
