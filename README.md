# lore-auth-bridge

`lore-auth-bridge` は、[Lore](https://lore.org/) の認証・認可を提供する Rust サービスです。
Google、Microsoft Entra ID、Keycloak などの OIDC IdP と連携してユーザーを認証し、
ユーザー・グループ・repository ごとの権限を管理します。

bridge は Lore の UCS Auth / ReBAC protocol を実装し、ログイン用トークンの発行、
repository ごとのトークン交換、JWKS による検証鍵の配信、
`loreserver` との repository 作成・削除の同期を行います。管理には CLI または
任意で有効化する Web UI を使用できます。

主な実行ファイル:

- `lore-auth-server`: HTTP / gRPC サーバー
- `lore-authctl`: ユーザー、グループ、権限などを管理する CLI
- `lore-claimprobe`: Lore binary との JWT claim contract を検証する CLI

## ドキュメント

詳細は [radicalgrimoire の Lore ドキュメント](https://github.com/radicalgrimoire/radicalgrimoire/tree/main/lore) を参照してください。

- [bridge の構築手順](https://github.com/radicalgrimoire/radicalgrimoire/tree/main/lore/setup/lore-auth-bridge)
- [IdP を使わないローカル検証](https://github.com/radicalgrimoire/radicalgrimoire/blob/main/lore/setup/003-local-auth-quickstart.md)
- [bridge の開発・互換性検証](https://github.com/radicalgrimoire/radicalgrimoire/blob/main/lore/operations/006-bridge-validation.md)
- [token 発行と device flow](https://github.com/radicalgrimoire/radicalgrimoire/blob/main/lore/operations/005-token-flows.md)

JWT、IdP の client secret、秘密鍵をログや repository に残さないでください。
一部の CLI や Web の token flow はトークン本文を表示するため、取り扱いに注意してください。

## ビルドと構築

Rust と Cargo を用意し、repository の root で bridge の binary をビルドします。

```bash
cargo build --locked --release -p lore-auth-server -p lore-authctl
```

`lore-auth-server` と `lore-authctl` は `target/release/` に作られます。
設定、証明書、DB、nginx と service の配置は
[bridge の構築手順](https://github.com/radicalgrimoire/radicalgrimoire/tree/main/lore/setup/lore-auth-bridge)を参照してください。
既存環境の更新は[更新手順](https://github.com/radicalgrimoire/radicalgrimoire/blob/main/lore/operations/007-bridge-upgrade.md)に従います。
