# envelope-vault

Cofre de segredos com **envelope encryption**, escrito em Java 21 e Spring Boot. Ele guarda senhas,
API keys e tokens de outros sistemas de modo que um vazamento do banco não exponha nada legível,
que trocar a chave mestra não exija recifrar todos os dados e que cada acesso deixe um rastro
que nem quem administra o banco consegue apagar em silêncio.

> Status: em construção. Acompanhe pelo [quadro do projeto](https://github.com/users/PedroMAlex/projects/2).

## O que ele faz

- **Guarda segredos cifrados.** Cada versão de segredo tem a sua própria chave de dados (DEK); a DEK é
  embrulhada por uma chave mestra (KEK) que nunca vai para o banco.
- **Amarra cada ciphertext ao seu registro.** A associated data do AEAD impede mover um segredo cifrado
  para outra linha.
- **Rotaciona a chave mestra sem downtime**, e tem um fluxo separado para quando a chave foi comprometida.
- **Controla o acesso por cliente.** Cada cliente se autentica por API key e só enxerga os caminhos das
  suas políticas (`payments/*`). Proibido e inexistente são indistinguíveis.
- **Audita cada acesso** numa cadeia de HMAC com âncora fora do banco: editar ou apagar uma entrada é detectável.

## Como o desenho foi decidido

As decisões estão escritas antes do código e o código segue elas:

| Documento | Assunto |
|---|---|
| [Modelo de ameaças](docs/threat-model.md) | Ativos, atacantes, fronteiras e as ameaças T1–T9 |
| [ADR-0001](docs/adr/0001-envelope-encryption-com-tink.md) | Envelope encryption com Google Tink |
| [ADR-0002](docs/adr/0002-armazenamento-e-rotacao-da-chave-mestra.md) | Armazenamento e rotação da chave mestra |
| [ADR-0003](docs/adr/0003-clean-architecture-verificada-pelo-archunit.md) | Clean Architecture verificada pelo ArchUnit |
| [ADR-0004](docs/adr/0004-trilha-de-auditoria-com-hmac-e-ancora.md) | Trilha de auditoria com cadeia de HMAC e âncora no log |
| [Questionamento da Fase 2](docs/notas/questionamento-fase-2.md) | As 19 perguntas que testaram o desenho e o que elas mudaram |

A maior parte do código é escrita por agentes de IA, sempre por pull request revisado por um humano.
As regras que eles seguem estão em [`AGENTS.md`](AGENTS.md), e as regras de arquitetura são testes
que reprovam o build.

## Stack

Java 21 · Spring Boot · Maven · Google Tink · PostgreSQL · Flyway · ArchUnit · JUnit 5 · Testcontainers · GitHub Actions

## Roadmap

Cinco semanas, de 21/12/2026 a 24/01/2027. Cada semana é um milestone no GitHub e cada item vira um ou mais issues pequenos.

### Semana 1 — Fundação (21/12 a 27/12)

- Esqueleto do projeto: Spring Boot com Maven, pacotes da ADR-0003 com `package-info.java`.
- As seis regras da ADR-0003 como testes ArchUnit.
- `docker-compose` com PostgreSQL e Flyway para as migrações.
- GitHub Actions rodando build e testes em todo PR.
- Documentos atualizados com as mudanças decididas no questionamento da Fase 2.

### Semana 2 — Envelope encryption e segredos (28/12 a 03/01)

- Tipo de valor mascarado para segredos e material de chave (T7).
- Portas de criptografia no domínio e adapter Tink: DEK `AES256_GCM` por versão, embrulhada pela KEK, AAD `uuid:version` (T1, T2).
- `MasterKeyProvider` lendo o keyset do arquivo em `VAULT_MASTER_KEYSET_PATH`, com falha fechada no start; script que gera o keyset local.
- Segredos versionados: criar, ler a versão mais recente, ler uma versão, atualizar e manter as últimas 5.

### Semana 3 — Clientes e controle de acesso (04/01 a 10/01)

- API keys `evk_…` guardadas como SHA-256, mostradas uma vez, revogáveis (T5).
- Primeiro admin criado por token de bootstrap de uso único; admin gerencia clientes e políticas, mas não lê segredos.
- Políticas por prefixo de caminho, casando por segmento e negando por padrão (T4).
- Mesmo 404 para proibido e inexistente, com a política avaliada antes do banco (T9).
- Rate limiting por IP antes da autenticação e por cliente depois dela (T9).

### Semana 4 — Auditoria (11/01 a 17/01)

- Toda leitura, escrita, negação e operação de admin auditada, na mesma transação, com falha fechada.
- Cadeia de HMAC com chave em keyset próprio e topo da cadeia travado contra escrita concorrente (T6).
- Checkpoint periódico do topo da cadeia no log e endpoint de verificação contra um checkpoint.
- Actuator restrito a `health`; teste que procura valores de segredo nos logs (T7).

### Semana 5 — Rotação e entrega (18/01 a 24/01)

- Rotação da KEK: nova chave primária, re-embrulho em lotes retomável, chave antiga desabilitada e destruída após 7 dias (T3).
- Fluxo de incidente: DEK nova e recifragem de cada segredo.
- Medição do custo das duas decifrações por leitura (prometida na ADR-0001).
- README final com guia de execução e demonstração, e release `v1.0.0` na `main`.

### Fora do prazo

Servidor MCP, Kubernetes, KMS de nuvem ou HSM, alta disponibilidade e múltiplas instâncias. O desenho
deixa uma porta para o KMS (`MasterKeyProvider`), mas ele não será implementado.

## Como rodar

Pré-requisitos: JDK 21 ou mais novo e Docker. O Maven vem pelo wrapper (`./mvnw`), não precisa instalar.

```bash
# Compila e roda todos os testes: unitários, regras de arquitetura e integração
./mvnw verify
```

Os testes nunca usam chaves commitadas: cada execução gera keysets novos na hora.
Os testes de integração (classes `*IT`) **exigem Docker**: cada execução sobe um PostgreSQL 16 num
container pelo Testcontainers, aplica as migrações do Flyway e roda a aplicação inteira contra ele.
Não dependem do banco do `docker-compose`.

Para subir o cofre localmente:

```bash
# Banco de desenvolvimento (PostgreSQL 16, só em 127.0.0.1)
docker compose up -d

# Chave mestra de desenvolvimento em .keys/ (ignorada pelo git), com permissão 0400.
# O script imprime o export de VAULT_MASTER_KEYSET_PATH; rode o que ele mostrar.
./scripts/generate-dev-keyset.sh

# A conexão vem do ambiente, nunca de um arquivo do repositório
export VAULT_DB_URL=jdbc:postgresql://localhost:5432/vault
export VAULT_DB_USER=vault
export VAULT_DB_PASSWORD=vault-dev-only
./mvnw spring-boot:run

# Em outro terminal
curl http://localhost:8080/actuator/health
```

### O primeiro administrador

O cofre nunca nasce com uma credencial padrão. O primeiro admin é criado com um token de uso único
que só o operador conhece:

```bash
# Um token aleatório num arquivo que só o dono lê (0400); o cofre recusa subir se não for assim
umask 077 && openssl rand -hex 32 > .keys/bootstrap-token && chmod 400 .keys/bootstrap-token
export VAULT_BOOTSTRAP_TOKEN_PATH="$PWD/.keys/bootstrap-token"

# Com o cofre no ar: troca o token pelo primeiro admin e devolve a API key dele, uma única vez
curl -s -X POST http://localhost:8080/v1/bootstrap \
  -H "Authorization: Bearer $(cat .keys/bootstrap-token)" \
  -H "Content-Type: application/json" -d '{"name": "first-admin"}'
```

O bootstrap funciona uma vez só. Depois dele, o arquivo do token pode e deve ser apagado. Sem
`VAULT_BOOTSTRAP_TOKEN_PATH`, o bootstrap fica desligado.

### Clientes e API keys

Toda rota exige `Authorization: Bearer evk_…`, menos `/actuator/health` e o bootstrap. Sem chave, ou com
uma chave inválida ou revogada, a resposta é sempre o mesmo 401. A chave de `admin` cadastra e revoga
clientes, mas não lê nem escreve segredos (403); a chave de `client` usa só as rotas de segredo.

```bash
# Com a chave do admin: cadastra um cliente e recebe a API key dele, uma única vez
curl -s -X POST http://localhost:8080/v1/admin/clients \
  -H "Authorization: Bearer $ADMIN_KEY" \
  -H "Content-Type: application/json" -d '{"name": "billing", "scope": "client"}'

# Com a chave do cliente: grava e lê um segredo
curl -s -X PUT http://localhost:8080/v1/secrets/payments/stripe-key \
  -H "Authorization: Bearer $CLIENT_KEY" \
  -H "Content-Type: application/json" -d '{"value": "..."}'

# Com a chave do admin: revoga a chave do cliente; vale já na requisição seguinte
curl -s -X DELETE http://localhost:8080/v1/admin/clients/$CLIENT_ID/key \
  -H "Authorization: Bearer $ADMIN_KEY"
```

As regras da ADR-0003 ficam em `src/test/java/.../architecture/`. Cada regra tem um fixture que a
viola de propósito, e o teste exige que ela reprove: uma regra que não pega nada não passa.

O cofre ainda não tem lógica de negócio. O que existe a cada semana está no [roadmap](#roadmap).
