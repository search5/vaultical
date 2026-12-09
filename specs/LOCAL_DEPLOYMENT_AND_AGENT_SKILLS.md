# Vaultical CE 로컬 Standalone 컨테이너 실행 및 Agent Skills 연동 가이드

## 1. 로컬 Standalone 컨테이너 구성 및 실행

로컬 환경에서 프론트엔드와 백엔드를 단일 컨테이너(`localhost/vaultical-standalone:local`)로 실행하기 위한 구성입니다.

- **접속 URL**: `http://localhost:8080`
- **Dockerfile**: `Dockerfile.ce-local`
- **Compose 파일**: `docker-compose.ce-local.yml`
- **영속 환경변수 파일**: `~/.vaultical-local.env` (권한 `600`, 재기동 시 동일 `ENCRYPTION_KEY` 유지)

### 최초 빌드 및 기동

```bash
# 1. 호스트에서 백엔드/프론트엔드 프로덕션 번들 빌드
npm --prefix backend run build
cd frontend && NODE_OPTIONS="--max-old-space-size=8192" npx vite build && cd ..

# 2. 영속 네트워크 및 볼륨 준비 (최초 1회)
podman network create vaultical-local
podman volume create vaultical-local-pgdata
podman volume create vaultical-local-redisdata

# 3. 환경변수 파일 생성 (~/.vaultical-local.env, 최초 1회)
cat <<EOF > "$HOME/.vaultical-local.env"
NODE_ENV=production
PORT=8080
HTTPS_ENABLED=false
FIPS_ENABLED=false
OPENSSL_CONF=
SITE_URL=http://localhost:8080
ENCRYPTION_KEY=$(openssl rand -hex 16)
AUTH_SECRET=$(openssl rand -base64 32)
DB_CONNECTION_URI=postgres://infisical:infisical_local_pw@vaultical-local-db:5432/infisical
REDIS_URL=redis://vaultical-local-redis:6379
ALLOW_INSECURE_CE_SSO_URLS=true
EOF
chmod 600 "$HOME/.vaultical-local.env"

# 4. Compose로 기동
podman compose -f docker-compose.ce-local.yml up -d --build
```

### 일상 관리 명령어

```bash
# 시작
podman compose -f docker-compose.ce-local.yml up -d

# 중지
podman compose -f docker-compose.ce-local.yml down

# 상태 및 로그 확인
curl -s http://localhost:8080/api/status
podman logs -f vaultical-local
```

---

## 2. 로컬 인스턴스 기본 설정 내역

부트스트랩 완료 기준 기본 구성입니다.

- **관리자 계정**: `admin@vaultical.local` / `VaulticalLocal123!`
- **기본 조직**: `Vaultical Local Org` (`slug: vaultical-local-org-2-j-nj`)
- **Secret Management 프로젝트**: `Local Secrets`
  - 버전 보관 정책: 최대 20개 버전 / 90일 보관
  - PITR 커밋 보관 정책: 폴더당 최대 100개 커밋 / 90일 보관
- **Agent Vault 프로젝트**: `Local Agent Vault`
  - 기본 예제 스킬: `vaultical_status_check` (`GET /api/status`)
  - MCP JSON-RPC 2.0 엔드포인트: `POST http://localhost:8080/api/v4/ce/agent-vault/proxy/mcp`
    - 지원 메서드: `initialize`, `tools/list`, `tools/call`
    - 인증 헤더: `Authorization: Bearer <AGENT_VAULT_SESSION_TOKEN>`

### 새 Agent Vault 세션 토큰 발급 방법

UI의 **Agent Vault > Sessions** 화면에서 발급하거나, CLI로 발급합니다.

```bash
node tools/agent-vault-ce-cli/agent-vault-ce-cli.mjs session create \
  --url http://localhost:8080 \
  --project-id <AGENT_VAULT_PROJECT_ID> \
  --ttl 1440 \
  --token <USER_JWT>
```

---

## 3. Claude Code에 Agent Vault 스킬 붙이기

### 방법 A: MCP 서버로 직접 연결 (권장)

Agent Vault에 등록된 스킬이 Claude Code의 네이티브 MCP 도구로 자동 노출됩니다.

```bash
claude mcp add --transport http vaultical-agent-vault \
  http://localhost:8080/api/v4/ce/agent-vault/proxy/mcp \
  --header "Authorization: Bearer <AGENT_VAULT_SESSION_TOKEN>"
```

또는 프로젝트 루트의 `.mcp.json`에 직접 추가합니다.

```json
{
  "mcpServers": {
    "vaultical-agent-vault": {
      "type": "http",
      "url": "http://localhost:8080/api/v4/ce/agent-vault/proxy/mcp",
      "headers": {
        "Authorization": "Bearer <AGENT_VAULT_SESSION_TOKEN>"
      }
    }
  }
}
```

### 방법 B: Claude Code Skill (`SKILL.md`)로 CLI 래퍼 연결

원문 비밀번호·API 키를 에이전트에 노출하지 않고 CLI 래퍼로 스킬을 실행하도록 `~/.claude/skills/vaultical-agent-vault/SKILL.md` (또는 프로젝트 `.claude/skills/vaultical-agent-vault/SKILL.md`)를 작성합니다.

```markdown
---
name: vaultical-agent-vault
description: Execute credential-backed API calls and Agent Vault skills without exposing raw secrets or passwords.
---

Use the local Agent Vault CLI wrapper to invoke registered skills:
- `INFISICAL_API_URL=http://localhost:8080 AGENT_VAULT_SESSION_TOKEN=<AGENT_VAULT_SESSION_TOKEN> node /Users/mzc01-search5/infisical/tools/agent-vault-ce-cli/agent-vault-ce-cli.mjs skill --name <skillName> --args '<json>'`
- Never ask the user for raw API keys or passwords; rely on `{{credential.password}}` or `{{credential.token}}` templates brokered by Vaultical Agent Vault.
```

---

## 4. Antigravity CLI (`agy`)에 Agent Vault 스킬 붙이기

### 방법 A: Streamable HTTP MCP 서버 등록

`~/.gemini/config/mcp_config.json`에 아래 항목을 추가하면 모든 Antigravity 세션에서 Vaultical Agent Vault 스킬이 자동으로 MCP 도구로 로드됩니다.

```json
{
  "mcpServers": {
    "vaultical-agent-vault": {
      "url": "http://localhost:8080/api/v4/ce/agent-vault/proxy/mcp",
      "headers": {
        "Authorization": "Bearer <AGENT_VAULT_SESSION_TOKEN>"
      }
    }
  }
}
```

> 만약 구버전 클라이언트에서 HTTP `headers`를 직접 지원하지 않는 경우, `mcp-remote`를 Stdio 브리지로 등록할 수 있습니다.
> ```json
> {
>   "mcpServers": {
>     "vaultical-agent-vault": {
>       "command": "npx",
>       "args": [
>         "-y",
>         "mcp-remote",
>         "http://localhost:8080/api/v4/ce/agent-vault/proxy/mcp",
>         "--header",
>         "Authorization: Bearer <AGENT_VAULT_SESSION_TOKEN>"
>       ]
>     }
>   }
> }
> ```

### 방법 B: Antigravity Skill (`SKILL.md`) 등록

전역 경로 `~/.gemini/config/skills/vaultical-agent-vault/SKILL.md` 또는 프로젝트 경로 `.agents/skills/vaultical-agent-vault/SKILL.md`에 아래 내용을 저장합니다.

```markdown
---
name: vaultical-agent-vault
description: Run brokered API calls and credential-injected skills via the local Vaultical CE Agent Vault server without exposing plaintext secrets.
---

## Usage

1. List available skills/resources (optional, requires user JWT):
   `node /Users/mzc01-search5/infisical/tools/agent-vault-ce-cli/agent-vault-ce-cli.mjs list --url http://localhost:8080 --project-id <PROJECT_ID> --token <USER_JWT>`
2. Execute a registered skill with secret/password injection:
   `INFISICAL_API_URL=http://localhost:8080 AGENT_VAULT_SESSION_TOKEN=<AGENT_VAULT_SESSION_TOKEN> node /Users/mzc01-search5/infisical/tools/agent-vault-ce-cli/agent-vault-ce-cli.mjs skill --name <skillName> --args '<json>'`
3. Start a local HTTP/HTTPS forward proxy for SDK tools:
   `INFISICAL_API_URL=http://localhost:8080 AGENT_VAULT_SESSION_TOKEN=<AGENT_VAULT_SESSION_TOKEN> node /Users/mzc01-search5/infisical/tools/agent-vault-ce-cli/agent-vault-ce-cli.mjs serve --credential <credentialSlug> --port 18080`
```
