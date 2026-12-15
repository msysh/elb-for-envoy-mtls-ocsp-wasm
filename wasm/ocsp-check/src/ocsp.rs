//! OCSP リクエスト生成と応答検証 (proxy-wasm に依存しない判定ロジック)

use const_oid::db::rfc5912::{
    ECDSA_WITH_SHA_256, ECDSA_WITH_SHA_384, ID_EC_PUBLIC_KEY, ID_KP_OCSP_SIGNING, SECP_256_R_1,
    SECP_384_R_1,
};
use const_oid::ObjectIdentifier;
use der::asn1::{Any, ObjectIdentifier as Oid, OctetString};
use der::{Decode, DecodePem, Encode};
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha384};
use x509_cert::ext::pkix::ExtendedKeyUsage;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::Certificate;
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspRequest, OcspResponse, OcspResponseStatus, Request,
    ResponderId, TbsRequest, Version,
};

const ID_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const ID_PKIX_OCSP_BASIC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");
const ID_CE_EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    Good,
    Revoked,
    Unknown,
}

pub type Result<T> = core::result::Result<T, String>;

/// XFCC ヘッダーの `Cert="<URL エンコードされた PEM>"` からクライアント証明書を取り出す
pub fn cert_from_xfcc(xfcc: &str) -> Result<Certificate> {
    // 複数要素 (",") がある場合は最後 (= Envoy 自身が付与した要素) を使う
    let elem = xfcc.rsplit(',').next().unwrap_or("");
    let start = elem.find("Cert=\"").ok_or("XFCC に Cert がない")? + 6;
    let end = elem[start..].find('"').ok_or("XFCC の Cert が閉じていない")? + start;
    let pem = percent_encoding::percent_decode_str(&elem[start..end])
        .decode_utf8()
        .map_err(|e| format!("URL デコード失敗: {e}"))?;
    Certificate::from_pem(pem.as_bytes()).map_err(|e| format!("証明書の解析失敗: {e}"))
}

/// RFC 6960 の CertID (SHA-1) を作る
pub fn cert_id(issuer: &Certificate, cert: &Certificate) -> Result<CertId> {
    let name_der = issuer.tbs_certificate.subject.to_der().map_err(|e| e.to_string())?;
    let key = issuer.tbs_certificate.subject_public_key_info.subject_public_key.raw_bytes();
    Ok(CertId {
        hash_algorithm: AlgorithmIdentifierOwned { oid: ID_SHA1, parameters: Some(Any::null()) },
        issuer_name_hash: OctetString::new(Sha1::digest(&name_der).to_vec()).map_err(|e| e.to_string())?,
        issuer_key_hash: OctetString::new(Sha1::digest(key).to_vec()).map_err(|e| e.to_string())?,
        serial_number: cert.tbs_certificate.serial_number.clone(),
    })
}

/// OCSP リクエスト (DER, nonce なし)
pub fn build_request(id: &CertId) -> Result<Vec<u8>> {
    OcspRequest {
        tbs_request: TbsRequest {
            version: Version::V1,
            requestor_name: None,
            request_list: vec![Request { req_cert: id.clone(), single_request_extensions: None }],
            request_extensions: None,
        },
        optional_signature: None,
    }
    .to_der()
    .map_err(|e| e.to_string())
}

/// OCSP 応答を検証して証明書の状態を返す。検証に失敗した場合は Err (呼び出し側で拒否する)
pub fn evaluate(resp_der: &[u8], issuer: &Certificate, id: &CertId, now_unix: u64) -> Result<Status> {
    let resp = OcspResponse::from_der(resp_der).map_err(|e| format!("OCSP 応答の解析失敗: {e}"))?;
    if resp.response_status != OcspResponseStatus::Successful {
        return Err(format!("responseStatus={:?}", resp.response_status));
    }
    let bytes = resp.response_bytes.ok_or("responseBytes がない")?;
    if bytes.response_type != ID_PKIX_OCSP_BASIC {
        return Err("BasicOCSPResponse ではない".into());
    }
    let basic = BasicOcspResponse::from_der(bytes.response.as_bytes())
        .map_err(|e| format!("BasicOCSPResponse の解析失敗: {e}"))?;

    // 署名者の公開鍵を決める (CA 自身 or CA が発行した OCSP 署名用の委任証明書)
    let signer_spki = select_signer(&basic, issuer)?;
    let tbs = basic.tbs_response_data.to_der().map_err(|e| e.to_string())?;
    let sig = basic.signature.as_bytes().ok_or("署名が不正")?;
    verify_ecdsa(&signer_spki, &basic.signature_algorithm.oid, &tbs, sig)?;

    let single = basic
        .tbs_response_data
        .responses
        .iter()
        .find(|r| {
            r.cert_id.issuer_name_hash == id.issuer_name_hash
                && r.cert_id.issuer_key_hash == id.issuer_key_hash
                && r.cert_id.serial_number == id.serial_number
        })
        .ok_or("対象証明書の応答がない")?;

    let this_update = single.this_update.0.to_unix_duration().as_secs();
    if now_unix + 300 < this_update {
        return Err("thisUpdate が未来".into());
    }
    if let Some(next) = &single.next_update {
        if now_unix > next.0.to_unix_duration().as_secs() {
            return Err("nextUpdate を過ぎている".into());
        }
    }

    Ok(match single.cert_status {
        CertStatus::Good(_) => Status::Good,
        CertStatus::Revoked(_) => Status::Revoked,
        CertStatus::Unknown(_) => Status::Unknown,
    })
}

fn select_signer(basic: &BasicOcspResponse, issuer: &Certificate) -> Result<SubjectPublicKeyInfoOwned> {
    let ca = &issuer.tbs_certificate;
    let ca_key_hash = Sha1::digest(ca.subject_public_key_info.subject_public_key.raw_bytes());
    let by_ca = match &basic.tbs_response_data.responder_id {
        ResponderId::ByName(n) => *n == ca.subject,
        ResponderId::ByKey(k) => *k.as_bytes() == ca_key_hash[..],
    };
    if by_ca {
        return Ok(ca.subject_public_key_info.clone());
    }

    for c in basic.certs.iter().flatten() {
        let t = &c.tbs_certificate;
        let matches = match &basic.tbs_response_data.responder_id {
            ResponderId::ByName(n) => *n == t.subject,
            ResponderId::ByKey(k) => {
                *k.as_bytes() == Sha1::digest(t.subject_public_key_info.subject_public_key.raw_bytes())[..]
            }
        };
        if !matches {
            continue;
        }
        // 委任証明書: CA が署名していること、EKU に OCSPSigning を含むこと
        if t.issuer != ca.subject {
            return Err("委任証明書の発行者が CA ではない".into());
        }
        let tbs = t.to_der().map_err(|e| e.to_string())?;
        let sig = c.signature.as_bytes().ok_or("委任証明書の署名が不正")?;
        verify_ecdsa(&ca.subject_public_key_info, &c.signature_algorithm.oid, &tbs, sig)?;
        let has_ocsp_signing = t.extensions.iter().flatten().any(|e| {
            e.extn_id == ID_CE_EXT_KEY_USAGE
                && ExtendedKeyUsage::from_der(e.extn_value.as_bytes())
                    .map(|eku| eku.0.contains(&ID_KP_OCSP_SIGNING))
                    .unwrap_or(false)
        });
        if !has_ocsp_signing {
            return Err("委任証明書に OCSPSigning がない".into());
        }
        return Ok(t.subject_public_key_info.clone());
    }
    Err("署名者が CA でも委任証明書でもない".into())
}

/// ECDSA (P-256 / P-384 × SHA-256 / SHA-384) の署名検証
fn verify_ecdsa(spki: &SubjectPublicKeyInfoOwned, alg: &Oid, msg: &[u8], sig_der: &[u8]) -> Result<()> {
    use p384::ecdsa::signature::hazmat::PrehashVerifier;

    if spki.algorithm.oid != ID_EC_PUBLIC_KEY {
        return Err("EC 鍵ではない".into());
    }
    let hash = if *alg == ECDSA_WITH_SHA_256 {
        Sha256::digest(msg).to_vec()
    } else if *alg == ECDSA_WITH_SHA_384 {
        Sha384::digest(msg).to_vec()
    } else {
        return Err(format!("未対応の署名アルゴリズム: {alg}"));
    };
    let curve: Oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as().ok())
        .ok_or("曲線が不明")?;
    let key = spki.subject_public_key.raw_bytes();
    let ok = if curve == SECP_384_R_1 {
        let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(key).map_err(|e| e.to_string())?;
        let s = p384::ecdsa::Signature::from_der(sig_der).map_err(|e| e.to_string())?;
        vk.verify_prehash(&hash, &s).is_ok()
    } else if curve == SECP_256_R_1 {
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(key).map_err(|e| e.to_string())?;
        let s = p256::ecdsa::Signature::from_der(sig_der).map_err(|e| e.to_string())?;
        vk.verify_prehash(&hash, &s).is_ok()
    } else {
        return Err(format!("未対応の曲線: {curve}"));
    };
    if ok { Ok(()) } else { Err("署名検証に失敗".into()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ダミー CA で生成したテストデータ (testdata/gen.sh)
    const CA: &[u8] = include_bytes!("../testdata/ca.crt");
    const GOOD_CERT: &[u8] = include_bytes!("../testdata/good.crt");
    const REVOKED_CERT: &[u8] = include_bytes!("../testdata/revoked.crt");
    const GOOD_RESP: &[u8] = include_bytes!("../testdata/good.der");
    const REVOKED_RESP: &[u8] = include_bytes!("../testdata/revoked.der");
    // 2027-01-01T00:00:00Z (応答の有効期間内)
    const NOW: u64 = 1_798_761_600;
    // 2084-01-29T16:00:00Z (nextUpdate 2081-09 より後)
    const AFTER_NEXT_UPDATE: u64 = 3_600_000_000;

    fn ca() -> Certificate {
        Certificate::from_pem(CA).unwrap()
    }

    fn id_of(pem: &[u8]) -> CertId {
        cert_id(&ca(), &Certificate::from_pem(pem).unwrap()).unwrap()
    }

    #[test]
    fn good() {
        assert_eq!(evaluate(GOOD_RESP, &ca(), &id_of(GOOD_CERT), NOW), Ok(Status::Good));
    }

    #[test]
    fn revoked() {
        assert_eq!(evaluate(REVOKED_RESP, &ca(), &id_of(REVOKED_CERT), NOW), Ok(Status::Revoked));
    }

    #[test]
    fn response_for_other_cert_is_rejected() {
        assert!(evaluate(GOOD_RESP, &ca(), &id_of(REVOKED_CERT), NOW).is_err());
    }

    #[test]
    fn tampered_response_is_rejected() {
        // 署名対象 (tbsResponseData) の末尾 1 バイト (nonce 拡張の値) を改ざん
        let resp = OcspResponse::from_der(GOOD_RESP).unwrap();
        let basic = BasicOcspResponse::from_der(resp.response_bytes.unwrap().response.as_bytes()).unwrap();
        let tbs = basic.tbs_response_data.to_der().unwrap();
        let start = GOOD_RESP.windows(tbs.len()).position(|w| w == &tbs[..]).unwrap();
        let mut r = GOOD_RESP.to_vec();
        r[start + tbs.len() - 1] ^= 0x01;
        assert_eq!(evaluate(&r, &ca(), &id_of(GOOD_CERT), NOW), Err("署名検証に失敗".into()));
    }

    #[test]
    fn expired_response_is_rejected() {
        assert!(evaluate(GOOD_RESP, &ca(), &id_of(GOOD_CERT), AFTER_NEXT_UPDATE).is_err());
    }

    #[test]
    fn xfcc_parsing() {
        let pem = std::str::from_utf8(GOOD_CERT).unwrap();
        let enc = percent_encoding::utf8_percent_encode(pem, percent_encoding::NON_ALPHANUMERIC);
        let xfcc = format!("By=spiffe://x;Hash=abc;Cert=\"{enc}\";Subject=\"CN=x\"");
        let c = cert_from_xfcc(&xfcc).unwrap();
        assert_eq!(c, Certificate::from_pem(GOOD_CERT).unwrap());
    }

    #[test]
    fn request_is_der() {
        let der = build_request(&id_of(GOOD_CERT)).unwrap();
        assert!(OcspRequest::from_der(&der).is_ok());
    }
}
