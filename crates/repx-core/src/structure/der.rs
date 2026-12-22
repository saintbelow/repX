//! DER, X.509 and PKCS #7 SignedData, enough to list who signed a file.
//!
//! Authenticode signatures (PE), Mach-O CMS blobs and APK signing blocks are
//! PKCS #7: certificates, and signer infos naming each signer by issuer and
//! serial number. This reads them structurally; it does not check any
//! cryptographic signature. Nesting is capped, and indefinite (BER) lengths
//! are accepted where signers produce them.

use super::{hexdump, Node};

/// One tag-length-value.
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    /// The identifier octet: class, constructed bit and low tag number.
    pub tag: u8,
    pub body: &'a [u8],
    /// Where the whole TLV starts in the input given to [`parse`].
    pub at: usize,
    /// Header and body together.
    pub len: usize,
}

const MAX_DEPTH: usize = 24;

impl<'a> Tlv<'a> {
    pub fn constructed(&self) -> bool {
        self.tag & 0x20 != 0
    }

    /// The TLVs inside a constructed one.
    pub fn kids(&self) -> Vec<Tlv<'a>> {
        let mut out = Vec::new();
        let mut at = 0;
        let base = self.at + (self.len - self.body.len());
        while at < self.body.len() && out.len() < 4096 {
            match parse_at(self.body, at, 0) {
                Some(t) => {
                    at += t.len;
                    out.push(Tlv {
                        at: base + t.at,
                        ..t
                    });
                }
                None => break,
            }
        }
        out
    }

    pub fn kid(&self, i: usize) -> Option<Tlv<'a>> {
        self.kids().get(i).copied()
    }

    /// The object identifier in dotted form.
    pub fn oid(&self) -> Option<String> {
        (self.tag == 0x06).then(|| oid_text(self.body))
    }

    /// An INTEGER, as hex.
    pub fn integer_hex(&self) -> String {
        let b = self.body;
        let skip = b
            .iter()
            .take_while(|&&x| x == 0)
            .count()
            .min(b.len().saturating_sub(1));
        b[skip..].iter().map(|x| format!("{x:02x}")).collect()
    }

    /// A string of any of the ASN.1 string types.
    pub fn string(&self) -> String {
        match self.tag {
            0x1e => {
                let u: Vec<u16> = self
                    .body
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&u)
            }
            0x0c | 0x13 | 0x14 | 0x16 | 0x1a | 0x12 | 0x80 | 0x81 | 0x82 | 0x86 => {
                String::from_utf8_lossy(self.body).into_owned()
            }
            _ => hexdump(self.body, 32),
        }
    }
}

/// Read one TLV at the start of `b`.
pub fn parse(b: &[u8]) -> Option<Tlv<'_>> {
    parse_at(b, 0, 0)
}

fn parse_at(b: &[u8], at: usize, depth: usize) -> Option<Tlv<'_>> {
    if depth > MAX_DEPTH {
        return None;
    }
    let tag = *b.get(at)?;
    let mut p = at + 1;
    if tag & 0x1f == 0x1f {
        // High tag numbers: base 128, at most four more bytes.
        for _ in 0..4 {
            let c = *b.get(p)?;
            p += 1;
            if c & 0x80 == 0 {
                break;
            }
        }
    }
    let first = *b.get(p)?;
    p += 1;
    if first == 0x80 {
        // Indefinite length (BER): contents end at a 00 00 end-of-contents.
        if tag & 0x20 == 0 {
            return None;
        }
        let start = p;
        loop {
            if b.get(p..p + 2)? == [0, 0] {
                return Some(Tlv {
                    tag,
                    body: &b[start..p],
                    at,
                    len: p + 2 - at,
                });
            }
            let inner = parse_at(b, p, depth + 1)?;
            p += inner.len;
        }
    }
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut v = 0usize;
        for _ in 0..n {
            v = v << 8 | *b.get(p)? as usize;
            p += 1;
        }
        v
    };
    let body = b.get(p..p.checked_add(len)?)?;
    Some(Tlv {
        tag,
        body,
        at,
        len: p + len - at,
    })
}

pub fn oid_text(b: &[u8]) -> String {
    let mut parts: Vec<u64> = Vec::new();
    let mut v = 0u64;
    for &c in b.iter().take(64) {
        v = v.wrapping_shl(7) | (c & 0x7f) as u64;
        if c & 0x80 == 0 {
            if parts.is_empty() {
                let first = (v / 40).min(2);
                parts.push(first);
                parts.push(v - first * 40);
            } else {
                parts.push(v);
            }
            v = 0;
        }
    }
    parts
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// A readable name for an object identifier, or the identifier.
pub fn oid_name(oid: &str) -> String {
    let name = match oid {
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.113549.1.1.4" => "MD5 with RSA",
        "1.2.840.113549.1.1.5" => "SHA-1 with RSA",
        "1.2.840.113549.1.1.10" => "RSA-PSS",
        "1.2.840.113549.1.1.11" => "SHA-256 with RSA",
        "1.2.840.113549.1.1.12" => "SHA-384 with RSA",
        "1.2.840.113549.1.1.13" => "SHA-512 with RSA",
        "1.2.840.10045.2.1" => "EC",
        "1.2.840.10045.4.1" => "ECDSA with SHA-1",
        "1.2.840.10045.4.3.2" => "ECDSA with SHA-256",
        "1.2.840.10045.4.3.3" => "ECDSA with SHA-384",
        "1.2.840.10045.4.3.4" => "ECDSA with SHA-512",
        "1.2.840.10045.3.1.7" => "P-256",
        "1.3.132.0.34" => "P-384",
        "1.3.132.0.35" => "P-521",
        "1.3.101.112" => "Ed25519",
        "2.16.840.1.101.3.4.2.1" => "SHA-256",
        "2.16.840.1.101.3.4.2.2" => "SHA-384",
        "2.16.840.1.101.3.4.2.3" => "SHA-512",
        "1.3.14.3.2.26" => "SHA-1",
        "1.2.840.113549.2.5" => "MD5",
        "1.2.840.113549.1.7.1" => "data",
        "1.2.840.113549.1.7.2" => "signedData",
        "1.2.840.113549.1.9.1" => "emailAddress",
        "1.2.840.113549.1.9.3" => "contentType",
        "1.2.840.113549.1.9.4" => "messageDigest",
        "1.2.840.113549.1.9.5" => "signingTime",
        "1.2.840.113549.1.9.6" => "countersignature",
        "1.2.840.113549.1.9.15" => "S/MIME capabilities",
        "1.2.840.113549.1.9.16.1.4" => "timestamp token info",
        "1.2.840.113549.1.9.16.2.12" => "signingCertificate",
        "1.2.840.113549.1.9.16.2.47" => "signingCertificateV2",
        "1.3.6.1.4.1.311.2.1.4" => "Authenticode indirect data",
        "1.3.6.1.4.1.311.2.1.11" => "Authenticode statement type",
        "1.3.6.1.4.1.311.2.1.12" => "Authenticode program information",
        "1.3.6.1.4.1.311.2.1.15" => "Authenticode PE image data",
        "1.3.6.1.4.1.311.2.1.21" => "individual code signing",
        "1.3.6.1.4.1.311.2.1.22" => "commercial code signing",
        "1.3.6.1.4.1.311.2.4.1" => "nested signature",
        "1.3.6.1.4.1.311.3.3.1" => "RFC 3161 timestamp",
        "1.3.6.1.4.1.311.10.3.13" => "lifetime signing",
        "1.2.840.113635.100.9.1" => "Apple CDHashes",
        "1.2.840.113635.100.9.2" => "Apple CDHashes 2",
        "2.5.4.3" => "CN",
        "2.5.4.5" => "serialNumber",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "street",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.15" => "businessCategory",
        "2.5.4.17" => "postalCode",
        "0.9.2342.19200300.100.1.1" => "UID",
        "1.3.6.1.4.1.311.60.2.1.3" => "jurisdictionC",
        "2.5.29.14" => "subject key identifier",
        "2.5.29.15" => "key usage",
        "2.5.29.17" => "subject alternative name",
        "2.5.29.19" => "basic constraints",
        "2.5.29.31" => "CRL distribution points",
        "2.5.29.32" => "certificate policies",
        "2.5.29.35" => "authority key identifier",
        "2.5.29.37" => "extended key usage",
        "1.3.6.1.5.5.7.1.1" => "authority information access",
        "1.3.6.1.5.5.7.3.1" => "server authentication",
        "1.3.6.1.5.5.7.3.2" => "client authentication",
        "1.3.6.1.5.5.7.3.3" => "code signing",
        "1.3.6.1.5.5.7.3.8" => "time stamping",
        _ => return oid.to_string(),
    };
    name.to_string()
}

/// An AlgorithmIdentifier's name.
fn alg(t: Option<Tlv>) -> String {
    t.and_then(|a| a.kid(0))
        .and_then(|o| o.oid())
        .map_or_else(|| "?".into(), |o| oid_name(&o))
}

/// A distinguished name as "CN=…, O=…".
pub fn name(t: &Tlv) -> String {
    let mut parts = Vec::new();
    for rdn in t.kids() {
        for atv in rdn.kids() {
            let k = atv.kids();
            if let (Some(o), Some(v)) = (k.first().and_then(|o| o.oid()), k.get(1)) {
                parts.push(format!("{}={}", oid_name(&o), v.string()));
            }
        }
    }
    parts.join(", ")
}

/// UTCTime or GeneralizedTime as "YYYY-MM-DD HH:MM:SS UTC".
pub fn time(t: &Tlv) -> String {
    let s = String::from_utf8_lossy(t.body);
    if !s.is_ascii() {
        return super::printable(&s);
    }
    let full = match t.tag {
        0x17 if s.len() >= 12 => {
            let yy: u32 = s[..2].parse().unwrap_or(0);
            format!("{}{s}", if yy >= 50 { "19" } else { "20" })
        }
        _ => s.to_string(),
    };
    if full.len() >= 14 && full.is_ascii() {
        format!(
            "{}-{}-{} {}:{}:{} UTC",
            &full[..4],
            &full[4..6],
            &full[6..8],
            &full[8..10],
            &full[10..12],
            &full[12..14]
        )
    } else {
        full
    }
}

/// An X.509 certificate.
pub fn certificate(c: &Tlv, base: usize) -> Node {
    let mut n = Node::new("Certificate").at(base + c.at, c.len);
    let Some(tbs) = c.kid(0) else {
        n.warn = true;
        return n;
    };
    let k = tbs.kids();
    let mut i = 0;
    let version = match k.first() {
        Some(v) if v.tag == 0xa0 => {
            i = 1;
            v.kid(0)
                .map_or(1, |x| x.body.last().copied().unwrap_or(0) as u32 + 1)
        }
        _ => 1,
    };
    let serial = k.get(i).map(Tlv::integer_hex).unwrap_or_default();
    let subject = k.get(i + 4).map(name).unwrap_or_default();
    let issuer = k.get(i + 2).map(name).unwrap_or_default();
    n.value = subject.clone();
    n.add("Subject", subject);
    n.add("Issuer", issuer);
    n.add("Serial number", serial);
    n.add("Version", format!("v{version}"));
    if let Some(v) = k.get(i + 3) {
        let t = v.kids();
        if let (Some(a), Some(b)) = (t.first(), t.get(1)) {
            n.add("Valid from", time(a));
            n.add("Valid until", time(b));
        }
    }
    if let Some(spki) = k.get(i + 5) {
        n.add("Public key", public_key(spki));
    }
    n.add("Signature algorithm", alg(c.kid(1)));
    for t in &k[(i + 6).min(k.len())..] {
        if t.tag == 0xa3 {
            if let Some(exts) = t.kid(0) {
                let mut e = Node::field("Extensions", format!("{}", exts.kids().len()));
                for x in exts.kids() {
                    e.push(extension(&x));
                }
                n.push(e);
            }
        }
    }
    n
}

fn public_key(spki: &Tlv) -> String {
    let a = spki.kid(0);
    let kind = alg(a);
    match kind.as_str() {
        "RSA" => {
            // The BIT STRING holds SEQUENCE { modulus, exponent }.
            let bits = spki
                .kid(1)
                .and_then(|bs| parse(bs.body.get(1..)?))
                .and_then(|seq| seq.kid(0))
                .map(|m| {
                    let b = m.body;
                    let skip = b.iter().take_while(|&&x| x == 0).count();
                    let rest = &b[skip..];
                    rest.first().map_or(0, |&f| {
                        (rest.len() - 1) * 8 + (8 - f.leading_zeros() as usize)
                    })
                });
            match bits {
                Some(n) => format!("RSA {n} bits"),
                None => kind,
            }
        }
        "EC" => {
            let curve = a
                .and_then(|a| a.kid(1))
                .and_then(|o| o.oid())
                .map_or_else(|| "?".into(), |o| oid_name(&o));
            format!("EC {curve}")
        }
        _ => kind,
    }
}

fn extension(x: &Tlv) -> Node {
    let k = x.kids();
    let oid = k.first().and_then(|o| o.oid()).unwrap_or_default();
    let critical = k
        .get(1)
        .is_some_and(|c| c.tag == 0x01 && c.body.first() == Some(&0xff));
    let value = k
        .last()
        .filter(|v| v.tag == 0x04)
        .and_then(|v| parse(v.body));
    let shown = match (oid.as_str(), value) {
        ("2.5.29.19", Some(v)) => {
            let ca = v
                .kid(0)
                .is_some_and(|c| c.tag == 0x01 && c.body.first() == Some(&0xff));
            format!("CA: {ca}")
        }
        ("2.5.29.15", Some(v)) => {
            let names = [
                "digital signature",
                "non-repudiation",
                "key encipherment",
                "data encipherment",
                "key agreement",
                "certificate signing",
                "CRL signing",
                "encipher only",
            ];
            let bits = v.body.get(1).copied().unwrap_or(0);
            names
                .iter()
                .enumerate()
                .filter(|(i, _)| bits & (0x80 >> i) != 0)
                .map(|(_, n)| *n)
                .collect::<Vec<_>>()
                .join(", ")
        }
        ("2.5.29.37", Some(v)) => v
            .kids()
            .iter()
            .filter_map(|o| o.oid())
            .map(|o| oid_name(&o))
            .collect::<Vec<_>>()
            .join(", "),
        ("2.5.29.14", Some(v)) => hexdump(v.body, 32),
        ("2.5.29.35", Some(v)) => v
            .kids()
            .iter()
            .find(|t| t.tag == 0x80)
            .map(|t| format!("key {}", hexdump(t.body, 32)))
            .unwrap_or_default(),
        ("2.5.29.17", Some(v)) => v
            .kids()
            .iter()
            .map(|t| t.string())
            .collect::<Vec<_>>()
            .join(", "),
        _ => String::new(),
    };
    Node::field(
        oid_name(&oid),
        format!("{shown}{}", if critical { " (critical)" } else { "" }),
    )
}

/// SignedData's content, unwrapped from a CMS OCTET STRING if it is one.
fn content<'a>(econtent: &Tlv<'a>) -> Option<Tlv<'a>> {
    let inner = econtent.kid(0)?;
    if inner.tag == 0x04 {
        parse(inner.body)
    } else {
        Some(inner)
    }
}

/// The SignedData inside a ContentInfo.
fn signed_data<'a>(blob: &'a [u8]) -> Option<Tlv<'a>> {
    let ci = parse(blob)?;
    let k = ci.kids();
    if k.first()?.oid()? != "1.2.840.113549.1.7.2" {
        return None;
    }
    k.get(1)?.kid(0)
}

/// The digest an Authenticode signature signs: (algorithm, hex).
pub fn authenticode_digest_of(blob: &[u8]) -> Option<(String, String)> {
    let sd = signed_data(blob)?;
    let eci = sd.kid(2)?;
    let k = eci.kids();
    if k.first()?.oid()? != "1.3.6.1.4.1.311.2.1.4" {
        return None;
    }
    let spc = content(k.get(1)?)?;
    let di = spc.kid(1)?;
    let a = alg(di.kid(0));
    let d = di.kid(1)?;
    Some((a, d.body.iter().map(|x| format!("{x:02x}")).collect()))
}

/// A PKCS #7 / CMS SignedData: its certificates and signers.
pub fn pkcs7(blob: &[u8], base: usize) -> Node {
    pkcs7_depth(blob, base, 0)
}

fn pkcs7_depth(blob: &[u8], base: usize, depth: usize) -> Node {
    let mut n = Node::field("PKCS #7 SignedData", "").at(base, blob.len());
    let Some(sd) = signed_data(blob) else {
        n.warn("ContentInfo", "not a SignedData");
        return n;
    };
    // Offsets of everything inside are relative to `blob`.
    let sd_base = base;
    let k = sd.kids();
    n.add(
        "Version",
        k.first().map(|v| v.integer_hex()).unwrap_or_default(),
    );
    if let Some(d) = k.get(1) {
        n.add(
            "Digest algorithms",
            d.kids()
                .iter()
                .map(|a| alg(Some(*a)))
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    if let Some(eci) = k.get(2) {
        let ct = eci.kid(0).and_then(|o| o.oid()).unwrap_or_default();
        n.add("Content type", oid_name(&ct));
    }
    let mut certs = Vec::new();
    let mut idx = 3;
    if let Some(c) = k.get(idx).filter(|c| c.tag == 0xa0) {
        let mut list = Node::new("Certificates");
        for cert in c.kids().iter().filter(|t| t.tag == 0x30).take(64) {
            let node = certificate(cert, sd_base);
            certs.push(node.clone());
            list.push(node);
        }
        list.value = certs.len().to_string();
        n.push(list);
        idx += 1;
    }
    if k.get(idx).is_some_and(|c| c.tag == 0xa1) {
        n.add("CRLs", "present");
        idx += 1;
    }
    let mut signers = Node::new("Signers");
    if let Some(set) = k.get(idx) {
        for si in set.kids().iter().take(16) {
            signers.push(signer(si, sd_base, &certs, depth));
        }
    }
    signers.value = signers.children.len().to_string();
    n.value = match signers.children.first() {
        Some(s) => format!("signed by {}", s.value),
        None => "no signers".into(),
    };
    n.push(signers);
    n
}

fn signer(si: &Tlv, base: usize, certs: &[Node], depth: usize) -> Node {
    let mut n = Node::new("Signer").at(base + si.at, si.len);
    let k = si.kids();
    let (mut issuer, mut serial) = (String::new(), String::new());
    if let Some(sid) = k.get(1) {
        if sid.tag == 0x30 {
            issuer = sid.kid(0).map(|t| name(&t)).unwrap_or_default();
            serial = sid.kid(1).map(|t| t.integer_hex()).unwrap_or_default();
        } else {
            n.add("Subject key identifier", hexdump(sid.body, 32));
        }
    }
    let cert = certs
        .iter()
        .find(|c| c.value_of("Issuer") == issuer && c.value_of("Serial number") == serial);
    n.value = cert.map_or_else(|| issuer.clone(), |c| c.value.clone());
    n.add("Issuer", issuer);
    n.add("Serial number", serial);
    n.add("Digest algorithm", alg(k.get(2).copied()));
    let mut i = 3;
    if let Some(sa) = k.get(i).filter(|t| t.tag == 0xa0) {
        n.push(attributes("Signed attributes", sa, base, depth));
        i += 1;
    }
    n.add("Signature algorithm", alg(k.get(i).copied()));
    if let Some(sig) = k.get(i + 1) {
        n.add("Signature", format!("{} bytes", sig.body.len()));
    }
    if let Some(ua) = k.get(i + 2).filter(|t| t.tag == 0xa1) {
        n.push(attributes("Unsigned attributes", ua, base, depth));
    }
    n
}

fn attributes(title: &str, set: &Tlv, base: usize, depth: usize) -> Node {
    let mut n = Node::new(title).at(base + set.at, set.len);
    for a in set.kids().iter().take(64) {
        let k = a.kids();
        let oid = k.first().and_then(|o| o.oid()).unwrap_or_default();
        let vals = k.get(1).map(|v| v.kids()).unwrap_or_default();
        let first = vals.first();
        let mut node = Node::field(oid_name(&oid), "").at(base + a.at, a.len);
        match (oid.as_str(), first) {
            ("1.2.840.113549.1.9.3", Some(v)) => {
                node.value = v.oid().map(|o| oid_name(&o)).unwrap_or_default()
            }
            ("1.2.840.113549.1.9.4", Some(v)) => node.value = hexdump(v.body, 64),
            ("1.2.840.113549.1.9.5", Some(v)) => node.value = time(v),
            ("1.3.6.1.4.1.311.2.1.12", Some(v)) => {
                // SpcSpOpusInfo: [0] program name, [1] more-info link.
                for t in v.kids() {
                    let inner = t.kid(0).map(|x| x.string()).unwrap_or_default();
                    node.add(
                        if t.tag == 0xa0 {
                            "Program"
                        } else {
                            "More info"
                        },
                        inner,
                    );
                }
            }
            ("1.2.840.113549.1.9.6", Some(v)) if depth < 3 => {
                node.push(signer(v, base, &[], depth + 1));
            }
            ("1.3.6.1.4.1.311.3.3.1" | "1.3.6.1.4.1.311.2.4.1", Some(v)) if depth < 3 => {
                node.push(pkcs7_depth(&v_bytes(v), base + v.at, depth + 1));
            }
            (_, Some(v)) => node.value = format!("{} bytes", v.len),
            _ => {}
        }
        n.push(node);
    }
    n
}

/// The whole encoding of a TLV, header included, rebuilt from its body.
fn v_bytes(t: &Tlv) -> Vec<u8> {
    let mut out = vec![t.tag];
    let n = t.body.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let len = n.to_be_bytes();
        let skip = len.iter().take_while(|&&x| x == 0).count();
        out.push(0x80 | (len.len() - skip) as u8);
        out.extend_from_slice(&len[skip..]);
    }
    out.extend_from_slice(t.body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_lengths_tags_and_oids() {
        // SEQUENCE { OID 1.2.840.113549.1.1.11, NULL }
        let b = [
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05,
            0x00,
        ];
        let t = parse(&b).unwrap();
        assert_eq!(t.len, 15);
        assert_eq!(t.kid(0).unwrap().oid().unwrap(), "1.2.840.113549.1.1.11");
        assert_eq!(alg(Some(t)), "SHA-256 with RSA");
        // Long form, and a length that runs past the end.
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend([7u8; 0x80]);
        assert_eq!(parse(&long).unwrap().body.len(), 0x80);
        assert!(parse(&long[..50]).is_none());
        // Indefinite length with an end-of-contents.
        let indef = [0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00];
        assert_eq!(parse(&indef).unwrap().kid(0).unwrap().integer_hex(), "05");
        // Nesting past the cap is refused, not followed.
        let deep: Vec<u8> = std::iter::repeat([0x30u8, 0x80])
            .take(100)
            .flatten()
            .collect();
        assert!(parse(&deep).is_none());
        let u = [
            0x17, 13, b'2', b'4', b'0', b'1', b'0', b'2', b'0', b'3', b'0', b'4', b'0', b'5', b'Z',
        ];
        assert_eq!(time(&parse(&u).unwrap()), "2024-01-02 03:04:05 UTC");
    }
}
