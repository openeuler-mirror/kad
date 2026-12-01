# KAD 组件签名与 RPM 验证

KAD 组件使用 Ed25519 分离签名。RPM 外层使用发行仓的 OpenPGP 签名和发行公钥。两者分别验证。[openEuler SP3 签名服务](https://docs.openeuler.org/zh/docs/24.03_LTS_SP3/server/security/cert_signature/overview_of_certificates_and_signatures.html) · [Signatrust 的 RPM/SRPM 说明](https://gitcode.com/openeuler/signatrust/blob/e71846ac280002c0e5a3dca3d1bbf901c1f8cf42/docs/how%20to%20sign%20rpm%26srpm%20file.md)

Ed25519 组件签名需要独立的密钥托管方和构建服务接入。下文给出支持分离签名的构建环境所需步骤。发行构建启用前，维护者须与发行方确认服务接入、公钥指纹的可信分发和密钥托管负责人。文中引用的 RPM/SRPM 服务仅说明发行包外层签名。

## 生成请求

使用同一份 Source0 和 SPEC 生成 SRPM 和签名请求。服务公钥模式的 Source0 含 `release/signing-policy.json`。将 `APPROVED_PUBLIC_KEY_FILE` 设为可信配置提供的 Ed25519 公钥文件，将 `APPROVED_KEY_SHA256` 设为通过独立可信渠道取得的公钥指纹，即 DER 编码的 SubjectPublicKeyInfo 的 SHA-256。请求输出目录须尚不存在。[准备四个构建文件](README.md)

```sh
dist=/absolute/new-kad-dist
topdir=/absolute/request-rpmbuild
request=/absolute/kad-signing-request
rpmbuild -bs --define "_topdir $topdir" --define "_sourcedir $dist" "$dist/kad.spec"
rpmbuild -bc --define "kad_release_public_key $APPROVED_PUBLIC_KEY_FILE" \
  --define "kad_release_key_sha256 $APPROVED_KEY_SHA256" --define "_topdir $topdir" --define "_sourcedir $dist" \
  --define "kad_unsigned_request_dir $request" "$dist/kad.spec"
```

构建节点完成 ELF strip 后生成 `request.json` 和组件清单，签名及封包须使用这些定稿字节。请求格式为 `kad14.signing-request/1`，记录 Source0、构建输入、`generation/generation.json`、`native-generation/kadctl` 和公钥的摘要及组件版本。组件清单记录各载荷的 SHA-256。保留完整请求目录和 SRPM。

## 独立签名

在独立签名节点上使用同一源码版本的签名工具。通过可信审批记录取得已核准请求的 `APPROVED_REQUEST_SHA256`，并核对它与待签名的源码、构建产物和依赖对应。提供请求 JSON、组件清单、可信公钥和仅保存在签名节点的私钥，指定新的输出目录。[签名工具](sign-generation-request.py)

```sh
python3 packaging/community-source/sign-generation-request.py \
  --request /absolute/signer-input/request.json \
  --manifest /absolute/signer-input/generation.json \
  --public-key /absolute/approved-signer-public.pem \
  --private-key /absolute/signer-node-key.pem \
  --approved-request-sha256 "$APPROVED_REQUEST_SHA256" \
  --output /absolute/kad-detached-signatures
```

将组件清单签名 `generation.sig` 和请求签名 `request.sig` 返回封包节点。

## 验签并封包

将原 SRPM、含已批准 `request.json` 的目录和两份分离签名交付封包节点。封包节点从该 SRPM 重新编译组件和 kadctl，核对本次生成的清单与 kadctl 是否与签名请求逐字节匹配。使用相同编译器构建、依赖、构建输入与公钥指纹。字节不匹配时须为实际产物重新取得批准。

```sh
rpmbuild --rebuild --define "kad_release_public_key $APPROVED_PUBLIC_KEY_FILE" \
  --define "kad_release_key_sha256 $APPROVED_KEY_SHA256" --define '_topdir /absolute/package-rpmbuild' \
  --define 'kad_unsigned_request_dir /absolute/kad-signing-request' \
  --define 'kad_signatures_dir /absolute/kad-detached-signatures' \
  /absolute/kad.src.rpm
```

封包工具按 Source0 的策略验证公钥、两份签名、构建输入和载荷摘要。签名缺失、无效或载荷不匹配都会终止封包。测试重建使用独立的公钥和签名授权配置。归档固定公钥模式另见[维护者重建说明](README.md#签名与独立重建)。

取得发行仓的 RPM 和 SRPM 后，使用该仓公布的可信公钥运行 `rpmkeys -Kv`，并将各文件的 SHA-256 与发行摘要核对。[openEuler SP3 RPM 验签说明](https://docs.openeuler.org/zh/docs/24.03_LTS_SP3/server/security/shangmi/rpm_signature_verification.html)
