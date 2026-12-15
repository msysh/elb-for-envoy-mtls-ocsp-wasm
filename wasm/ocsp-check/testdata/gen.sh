#!/bin/sh
# テスト用のダミー CA / クライアント証明書 / OCSP 応答を生成する (ネットワーク不要)
# 生成物は commit 済み。作り直すときだけ実行する。OpenSSL 3 が必要 (macOS 標準の LibreSSL は不可)
#   sh testdata/gen.sh
#   podman run --rm -v "$PWD/testdata:/w" -w /w docker.io/library/alpine:3.20 sh -c "apk add -q openssl && sh gen.sh"
set -eu
cd "$(dirname "$0")"

DAYS=20000 # 有効期間・nextUpdate を約 55 年先にして作り直しをほぼ不要にする (36500 日だと秒数が 32bit を超える)

# CA (P-384, 自己署名)
openssl ecparam -name secp384r1 -genkey -noout -out ca.key
openssl req -new -x509 -key ca.key -sha384 -days "$DAYS" -subj "/CN=Test CA" -out ca.crt

# クライアント証明書 (serial 01: good, 02: revoked)
for pair in good:01 revoked:02; do
  name=${pair%%:*}
  serial=${pair##*:}
  openssl ecparam -name prime256v1 -genkey -noout -out "$name.key"
  openssl req -new -key "$name.key" -subj "/CN=test-$name" -out "$name.csr"
  openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -set_serial "0x$serial" \
    -sha384 -days "$DAYS" -out "$name.crt"
  rm -f "$name.csr" "$name.key"
done

# OCSP responder 用の証明書 DB (02 を失効扱い)
printf 'V\t491231235959Z\t\t01\tunknown\t/CN=test-good\n' > index.txt
printf 'R\t491231235959Z\t261201000000Z\t02\tunknown\t/CN=test-revoked\n' >> index.txt

# OCSP 応答 (CA 自身が SHA-384 で署名)
for name in good revoked; do
  openssl ocsp -index index.txt -CA ca.crt -rsigner ca.crt -rkey ca.key -rmd sha384 \
    -issuer ca.crt -cert "$name.crt" -ndays "$DAYS" -respout "$name.der" -out /dev/null
done
rm -f index.txt ca.key ca.srl
