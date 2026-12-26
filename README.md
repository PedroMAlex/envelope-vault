# envelope-vault

Cofre de segredos com **envelope encryption**, escrito em Java 21 e Spring Boot. Ele guarda senhas,
API keys e tokens de outros sistemas de modo que um vazamento do banco não exponha nada legível,
que trocar a chave mestra não exija recifrar todos os dados e que cada acesso deixe um rastro
que nem quem administra o banco consegue apagar em silêncio.

> Status: pronto para a `v1.0.0`. O histórico está no [quadro do projeto](https://github.com/users/PedroMAlex/projects/2).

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
| [ADR-0005](docs/adr/0005-console-web-com-sessao-bff.md) | Console web servido pelo cofre, com sessão no servidor (proposta) |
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

Pré-requisitos: JDK 21 ou mais novo, Node 22.13 ou mais novo (com `npm`), Docker, `curl`, `openssl` e `jq`.
O Maven vem pelo wrapper (`./mvnw`), não precisa instalar.

O `./mvnw verify` também constrói o console web em `frontend/` (ADR-0005): roda `npm ci` sobre o
`package-lock.json` versionado, o lint, os testes do Vitest e o build do Vite, e empacota o resultado no jar.
O cofre serve o console em `/`, na mesma origem da API. Para mexer só no front-end, `npm run dev` e
`npm test` dentro de `frontend/`. Os componentes do shadcn/ui entram sob demanda, com `npx shadcn add <nome>`
dentro de `frontend/`, no PR da tela que os usa.

```bash
# Compila e roda todos os testes: unitários, regras de arquitetura e integração
./mvnw verify
```

Os testes nunca usam chaves commitadas: cada execução gera keysets novos na hora.
Os testes de integração (classes `*IT`) **exigem Docker**: cada execução sobe um PostgreSQL 16 num
container pelo Testcontainers, aplica as migrações do Flyway e roda a aplicação inteira contra ele.
Não dependem do banco do `docker-compose`. As regras da ADR-0003 ficam em `src/test/java/.../architecture/`.
Cada regra tem um fixture que a viola de propósito, e o teste exige que ela reprove: uma regra que não pega
nada não passa.

## Guia: do zero à auditoria verificada

O roteiro abaixo parte de um clone limpo e passa por tudo o que o cofre faz: subir, criar o primeiro admin,
cadastrar um cliente, guardar e ler um segredo, rotacionar a chave mestra e verificar a trilha de auditoria.
Use dois terminais na raiz do repositório: um para o cofre e outro para os comandos.

### 1. Banco, chaves e token de bootstrap

```bash
# Banco de desenvolvimento (PostgreSQL 16, só em 127.0.0.1:5432); --wait espera ele ficar saudável
docker compose up -d --wait

# Chave mestra e chave da auditoria em .keys/ (ignorada pelo git), com permissão 0400
./scripts/generate-dev-keyset.sh master
./scripts/generate-dev-keyset.sh audit

# Token de uso único para criar o primeiro admin, também 0400: o cofre recusa subir se não for assim
(umask 077 && openssl rand -hex 32 > .keys/bootstrap-token) && chmod 400 .keys/bootstrap-token
```

### 2. Subir o cofre (terminal 1)

```bash
export VAULT_MASTER_KEYSET_PATH="$PWD/.keys/master-keyset.json"
export VAULT_AUDIT_KEYSET_PATH="$PWD/.keys/audit-keyset.json"
export VAULT_BOOTSTRAP_TOKEN_PATH="$PWD/.keys/bootstrap-token"
# A conexão vem do ambiente, nunca de um arquivo do repositório
export VAULT_DB_URL=jdbc:postgresql://localhost:5432/vault
export VAULT_DB_USER=vault
export VAULT_DB_PASSWORD=vault-dev-only

# O log vai também para vault.log: os checkpoints da auditoria saem nele (passo 7). O -i mantém o tee vivo
# no Ctrl+C, para que o checkpoint gravado durante o desligamento chegue ao arquivo.
./mvnw spring-boot:run | tee -i vault.log
```

Se a porta 8080 estiver ocupada, exporte `SERVER_PORT` com outra porta e use-a no `VAULT` abaixo.
A inicialização falha fechada se faltar uma variável, se um keyset não for `0400` ou se for inválido.

### 3. Primeiro admin (terminal 2)

O cofre nunca nasce com uma credencial padrão. O token é trocado pelo primeiro admin uma única vez, e a API key
aparece só nessa resposta:

```bash
VAULT=http://localhost:8080
curl -s $VAULT/actuator/health

ADMIN_KEY=$(curl -s -X POST $VAULT/v1/bootstrap \
  -H "Authorization: Bearer $(cat .keys/bootstrap-token)" \
  -H "Content-Type: application/json" -d '{"name": "first-admin"}' | jq -r .apiKey)
echo "$ADMIN_KEY"   # evk_…

# Feito o bootstrap, o token não serve mais para nada
rm -f .keys/bootstrap-token
```

Sem o arquivo, o próximo start falharia fechado. Por isso o passo 6 tira a variável antes de reiniciar.

### 4. Um cliente com acesso a `payments/*`

A chave de `admin` cadastra clientes e políticas, mas não lê nem escreve segredos (403). A de `client` só usa
as rotas de segredo, e só dentro das suas políticas:

```bash
CLIENT=$(curl -s -X POST $VAULT/v1/admin/clients \
  -H "Authorization: Bearer $ADMIN_KEY" \
  -H "Content-Type: application/json" -d '{"name": "billing", "scope": "client"}')
CLIENT_ID=$(echo "$CLIENT" | jq -r .id)
CLIENT_KEY=$(echo "$CLIENT" | jq -r .apiKey)

curl -s -X PUT "$VAULT/v1/admin/clients/$CLIENT_ID/policies/payments/*" -H "Authorization: Bearer $ADMIN_KEY"
```

### 5. Guardar e ler um segredo

```bash
curl -s -X PUT $VAULT/v1/secrets/payments/stripe-key \
  -H "Authorization: Bearer $CLIENT_KEY" \
  -H "Content-Type: application/json" -d '{"value": "sk_test_demo"}'
curl -s $VAULT/v1/secrets/payments/stripe-key -H "Authorization: Bearer $CLIENT_KEY"

# Fora da política, a resposta é a mesma de um caminho que não existe: 404
curl -s -w ' [%{http_code}]\n' $VAULT/v1/secrets/hr/payroll -H "Authorization: Bearer $CLIENT_KEY"

# No banco, só ciphertext e a DEK embrulhada: nada legível sem o arquivo da chave mestra
docker compose exec -T postgres psql -U vault -d vault -c \
  "select version, kek_key_id, length(ciphertext) from secret_version"
```

### 6. Rotacionar a chave mestra

O cofre nunca escreve o keyset. O operador adiciona uma chave nova e a promove a primária com um script, e
reinicia o cofre. No terminal 1, pare o cofre com Ctrl+C e rode:

```bash
./scripts/add-master-key.sh
unset VAULT_BOOTSTRAP_TOKEN_PATH   # o token foi apagado no passo 3; sem a variável, o bootstrap fica desligado
./mvnw spring-boot:run | tee -i -a vault.log
```

No terminal 2, um admin inicia a rotação. Um worker re-embrulha as DEKs em lotes, sem tocar nos ciphertexts,
e as leituras continuam funcionando:

```bash
curl -s -X POST $VAULT/v1/admin/kek/rotate -H "Authorization: Bearer $ADMIN_KEY" | jq
# O worker passa a cada 10 s; repita o comando abaixo até o status ser "finished"
curl -s $VAULT/v1/admin/kek/rotate -H "Authorization: Bearer $ADMIN_KEY" | jq '{status, remaining, retiredKeys}'
curl -s $VAULT/v1/secrets/payments/stripe-key -H "Authorization: Bearer $CLIENT_KEY"
```

Com `status` em `finished` e `remaining` em 0, a chave antiga aparece como `disabled` em `retiredKeys`. Os
próximos passos dela estão em [Rotação da chave mestra](#rotação-da-chave-mestra).

### 7. Verificar a trilha de auditoria

Cada leitura, escrita, negação e operação de admin entra numa cadeia de HMAC. A consulta mostra as entradas sem
valores nem chaves:

```bash
curl -s "$VAULT/v1/admin/audit?limit=20" -H "Authorization: Bearer $ADMIN_KEY" \
  | jq -r '.entries[] | "\(.sequence) \(.operation) \(.outcome) \(.path // "")"'
```

O topo da cadeia sai no log como `audit checkpoint seq=<n> head=<mac>`, a cada hora e quando o cofre para.
O Ctrl+C do passo 6 gravou um checkpoint. Verifique a cadeia contra ele:

```bash
CHECKPOINT=$(grep -o 'audit checkpoint seq=[0-9]* head=[0-9a-f]*' vault.log | tail -1)
SEQ=$(echo "$CHECKPOINT" | sed 's/.*seq=\([0-9]*\).*/\1/')
HEAD=$(echo "$CHECKPOINT" | sed 's/.*head=//')
curl -s -X POST $VAULT/v1/audit/verify -H "Authorization: Bearer $ADMIN_KEY" \
  -H "Content-Type: application/json" -d "{\"seq\": $SEQ, \"head\": \"$HEAD\"}"
# {"intact":true,"checked":…,"brokenAt":null}
```

Quem edita ou apaga uma entrada direto no banco quebra a cadeia, e `brokenAt` aponta a primeira entrada
alterada. Para recomeçar do zero: `docker compose down -v && rm -rf .keys vault.log`.

## Operação

### Clientes e API keys

Toda rota exige `Authorization: Bearer evk_…`, menos `/actuator/health` e o bootstrap. Sem chave, ou com
uma chave inválida ou revogada, a resposta é sempre o mesmo 401. As API keys ficam no banco só como SHA-256.

```bash
# Lista os clientes com escopo, políticas e estado da chave (nunca a chave nem o hash)
curl -s $VAULT/v1/admin/clients -H "Authorization: Bearer $ADMIN_KEY" | jq

# Revoga a chave do cliente; vale já na requisição seguinte
curl -s -X DELETE $VAULT/v1/admin/clients/$CLIENT_ID/key -H "Authorization: Bearer $ADMIN_KEY"

# Tira uma política
curl -s -X DELETE "$VAULT/v1/admin/clients/$CLIENT_ID/policies/payments/*" -H "Authorization: Bearer $ADMIN_KEY"
```

### Rotação da chave mestra

O operador adiciona uma chave nova ao keyset com `./scripts/add-master-key.sh`, que a promove a primária, e
reinicia o cofre. Depois, um admin inicia a rotação e acompanha o progresso (ADR-0002, T3):

```bash
curl -s -X POST $VAULT/v1/admin/kek/rotate -H "Authorization: Bearer $ADMIN_KEY"
curl -s $VAULT/v1/admin/kek/rotate -H "Authorization: Bearer $ADMIN_KEY"
```

Em `retiredKeys`, cada chave antiga passa por `retiring`, `disabled`, `destroyable` e `destroyed`. Quando
nenhuma versão a referencia mais, o cofre a desabilita. A destruição é liberada depois da carência
(`vault.kek-rotation.destruction-grace`, padrão de 7 dias). O cofre nunca escreve o keyset, então quem tira a
chave do arquivo é o operador, com um script que recusa enquanto o cofre não disser `destroyable`:

```bash
VAULT_URL=$VAULT VAULT_ADMIN_API_KEY="$ADMIN_KEY" ./scripts/destroy-master-key.sh <key-id>
```

No reinício seguinte, o cofre vê que a chave sumiu e registra a destruição. Desabilitar e destruir entram na
trilha de auditoria.

### Incidente: a chave mestra pode ter vazado

Re-embrulhar não basta, porque quem tem a KEK antiga e um dump do banco já tem as DEKs. Depois de promover uma
chave nova com `./scripts/add-master-key.sh` e reiniciar o cofre, um admin dispara o fluxo de incidente (ADR-0002, T3):

```bash
curl -s -X POST $VAULT/v1/admin/kek/incident -H "Authorization: Bearer $ADMIN_KEY"
curl -s $VAULT/v1/admin/kek/incident -H "Authorization: Bearer $ADMIN_KEY"
```

Cada versão guardada ganha uma DEK nova e é recifrada, em lotes retomáveis, e o custo é proporcional ao volume de
dados. Iniciar o incidente encerra uma rotação de rotina em curso, e uma rotação não começa enquanto ele roda
(409). Quando o status chega a `finished`, `affectedPaths` lista os caminhos cujos donos devem trocar o valor na
origem. A lista traz só caminhos, nunca valores. Início, fim e cada caminho entram na trilha de auditoria.

A chave vazada precisa continuar no keyset até o fim, porque é ela que abre as DEKs antigas. `skipped` conta as
versões que não abriram e por isso mantêm a DEK antiga. Qualquer valor diferente de 0 pede investigação.

## Limites conhecidos

O que esta versão não faz, de propósito:

- **Instância única.** O rate limiting fica em memória, a chave desabilitada depois da rotação só deixa de
  valer na instância que rodou o worker, e o worker não tem coordenação entre processos. Duas instâncias no
  mesmo banco não são suportadas.
- **Sem KMS nem HSM.** A chave mestra é um keyset do Tink num arquivo `0400` lido no start (ADR-0002). Quem lê
  esse arquivo e o banco lê tudo. A porta `MasterKeyProvider` deixa o caminho aberto para um KMS, que não foi
  implementado.
- **TLS no proxy.** O cofre fala HTTP puro e confia em `X-Forwarded-For` só vindo de endereços internos. Ele
  precisa ficar atrás de um proxy que termine o TLS.
- **O keyset precisa de backup separado.** Perder o arquivo da chave mestra é perder todos os segredos.
  Perder o da auditoria é não conseguir mais verificar a cadeia.
- **A âncora da auditoria é o log.** Quem tem o banco e o pipeline de logs, ou o banco e o keyset da
  auditoria, pode reescrever a cadeia (fora de escopo no [modelo de ameaças](docs/threat-model.md)).
- **Root no host está fora de escopo.** Quem lê a memória do processo lê a chave mestra.
- **A chave comprometida não é destruída automaticamente.** Depois do fluxo de incidente, ela continua no
  keyset até o operador agir ([#55](https://github.com/PedroMAlex/envelope-vault/issues/55)).

## Custo de leitura

A ADR-0001 aceitou que toda leitura custa duas decifrações (a KEK desembrulha a DEK, e a DEK decifra o
valor) e prometeu medir esse custo. A medição roda no próprio processo, contra a ligação real (PostgreSQL
num container e os adapters do Tink), sem HTTP, para isolar a leitura:

```bash
./mvnw verify -Dtest=none -Dsurefire.failIfNoSpecifiedTests=false -Dit.test=ReadCostBenchmark
```

São 100 segredos por tamanho e 20.000 leituras de aquecimento, seguidas de 3 rodadas de 20.000 leituras
medidas. A tabela sai no terminal e em `target/benchmark/read-cost.md`. A classe não termina em `Test`
nem em `IT`, então o `./mvnw verify` do CI não a executa.

São dois laços:

- **Latência da leitura (p50 e p99):** cronometra `ReadSecret.read`, exatamente como a API a chama.
- **Fração em criptografia:** um segundo laço repete os três passos da leitura (buscar no banco,
  desembrulhar a DEK e decifrar o valor), cada um com o seu cronômetro. A fração é o tempo médio de
  criptografia dividido pelo tempo médio total desses passos.

Resultado em 25/12/2026, num AMD Ryzen 7 250 (16 threads) com JDK 25 (o projeto mira o 21) e PostgreSQL 16
no Docker local. Tempos em µs:

| Valor | Rodada | Leitura p50 | Leitura p99 | Busca no banco (média) | Desembrulhar a DEK (média) | Decifrar o valor (média) | Fração em criptografia |
|---|---|---|---|---|---|---|---|
| 64 B | 1 | 89,7 | 198,8 | 88,5 | 1,5 | 3,2 | 5,1% |
| 64 B | 2 | 88,2 | 211,0 | 102,4 | 2,1 | 3,7 | 5,4% |
| 64 B | 3 | 95,6 | 242,5 | 99,4 | 1,9 | 3,6 | 5,3% |
| 64 KiB | 1 | 278,4 | 680,7 | 269,9 | 2,2 | 28,9 | 10,3% |
| 64 KiB | 2 | 275,8 | 584,8 | 270,2 | 2,2 | 28,7 | 10,3% |
| 64 KiB | 3 | 403,3 | 839,1 | 374,4 | 3,7 | 34,0 | 9,1% |

- **A criptografia não é o gargalo.** As duas decifrações custam uns 5 µs para uma credencial típica
  (64 B), cerca de 5% da leitura. O resto é a consulta ao banco. No maior valor aceito (64 KiB), decifrar
  o valor cresce com o tamanho, e a fração fica perto de 10%.
- **Desembrulhar a DEK custa o mesmo em qualquer tamanho,** porque a DEK é sempre uma chave pequena.
- **Os tempos absolutos variam; a fração, quase nada.** A terceira rodada de 64 KiB saiu uns 40% mais
  lenta, porque a máquina estava ocupada com outra coisa. Mesmo assim, a fração em criptografia ficou
  entre 9% e 10%.
- **É o melhor caso do banco.** Os 100 segredos ficam o tempo todo no cache do PostgreSQL, e o p99 inclui
  pausas do GC, sem controle sobre elas.
- **Não entra aqui o caminho HTTP** (Tomcat, JSON, autenticação). Ele só aumenta a parte que não é
  criptografia.
