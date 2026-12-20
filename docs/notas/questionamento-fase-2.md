# Questionamento da Fase 2

Registro das perguntas feitas sobre o modelo de ameaças e as ADRs, e do que cada resposta decidiu.
Nenhuma ADR é alterada aqui: quando uma resposta muda uma decisão, ela fica anotada como
**mudança pendente**, à espera de um pedido explícito para virar edição de ADR.

## Q1 — A rotação mitiga uma KEK comprometida (T3)?

**Problema.** A ADR-0002 só re-embrulha as DEKs. Quem já tem a KEK antiga e um dump antigo tirou
dali as DEKs em claro; como elas não mudam na rotação, um dump posterior continua abrindo os
segredos antigos. A mitigação do T3 promete mais do que entrega.

**Decisão.** Separar rotação de rotina e resposta a incidente:
- *Rotação de rotina*: só re-embrulho, como na ADR-0002.
- *Incidente de KEK*: DEK nova e recifragem de cada segredo, mais aviso aos donos para trocar o valor na origem.

**Mudança pendente.** T3 no `docs/threat-model.md` e ADR-0002 (seção de rotação) precisam distinguir os dois fluxos.

## Q2 — A hash chain segura um insider com escrita no banco (T6)?

**Problema.** Com SHA-256 simples, quem escreve no banco apaga uma entrada e recalcula a cadeia
inteira; o endpoint de verificação continua dizendo "íntegra".

**Decisão.** Cada elo é um **HMAC** com chave guardada fora do banco, e o hash da cabeça da cadeia
é **ancorado** periodicamente fora do banco. O HMAC impede forjar elos; a âncora pega o corte da ponta.

**Mudança pendente.** T6 no `docs/threat-model.md`; provável ADR nova para a auditoria (onde fica a chave HMAC e onde a âncora é publicada).

> A partir da Q3, por pedido do mantenedor, cada pergunta foi fechada com a resposta recomendada.

## Q3 — Onde a âncora da cadeia é publicada?

**Decisão.** Uma linha estruturada no log da aplicação (`audit checkpoint seq=<n> head=<hmac>`), a cada hora,
coletada pela plataforma de logs. A verificação recebe um checkpoint tirado do log e confere se a cadeia
atual ainda passa por ele. Quem só tem o banco não alcança o log. Nenhuma dependência nova.

## Q4 — Onde fica a chave do HMAC da auditoria?

**Decisão.** Um keyset Tink próprio (`HMAC_SHA256`), num arquivo separado do da KEK, com o caminho em
`VAULT_AUDIT_KEYSET_PATH`. Propósitos diferentes, chaves diferentes: vazar uma não compromete a outra.
A implementação mora em `adapters.out.crypto` (regra 6 da ADR-0003).

## Q5 — O que entra na auditoria, e se a gravação falhar?

**Decisão.** Leituras, escritas, negações de acesso e operações administrativas. Se a entrada de auditoria
não puder ser gravada, a operação é negada (falha fechada): um acesso sem rastro é pior que um acesso negado.

## Q6 — Duas escritas simultâneas na cadeia

**Problema.** Duas transações leem a mesma cabeça e gravam dois elos com o mesmo anterior: a cadeia bifurca.

**Decisão.** Uma linha única de cabeça da cadeia, travada com `SELECT … FOR UPDATE` na mesma transação que
grava a entrada. As gravações de auditoria ficam serializadas, o que é aceitável nesta escala.

## Q7 — Transação atômica sem Spring na `application` (ADR-0003)

**Problema.** O segredo e a sua entrada de auditoria precisam ser gravados juntos, mas a regra 2 proíbe `@Transactional` na `application`.

**Decisão.** Um decorador transacional em `config` envolve cada caso de uso. A `application` continua pura;
a fronteira da transação é decisão de ligação, não de domínio.

## Q8 — Versões de segredo (questão aberta do threat model)

**Decisão.** Versões imutáveis. Cada atualização cria uma versão nova com DEK nova. Ficam as últimas 5;
a leitura padrão devolve a mais recente, e uma versão específica pode ser pedida.

**Mudança pendente.** Fechar a questão aberta 1 do `docs/threat-model.md`.

## Q9 — O que é o `secretId` da associated data?

**Decisão.** Um UUID interno, não o caminho (`payments/stripe-key`). A AAD é `uuid:version`. Renomear ou
mover um segredo não invalida o ciphertext; trocar ciphertexts entre linhas continua falhando (T2).

## Q10 — Como o prefixo de caminho da política casa (T4)?

**Decisão.** Por segmento: `payments/*` casa `payments/stripe-key`, mas não `payments-old/x`. Caminhos são
normalizados e rejeitados se tiverem `..`, `//` ou segmento vazio. Diferencia maiúsculas. Negar por padrão.

## Q11 — Mesmo erro para "não encontrado" e "proibido" (T9)

**Decisão.** A política é avaliada antes de consultar o banco. Negado e inexistente devolvem o mesmo status
(404) e o mesmo corpo. A diferença de tempo entre os dois não revela se um segredo proibido existe, porque
o caminho negado nunca chega ao banco.

## Q12 — Força bruta antes da autenticação (T9)

**Problema.** O rate limit por cliente não cobre quem ainda não tem credencial.

**Decisão.** Limite por IP nas falhas de autenticação, além do limite por cliente depois dela. Em memória,
porque há uma única instância. A defesa principal é a entropia: chaves de 256 bits não se adivinham.

**Mudança pendente.** T9 no `docs/threat-model.md`.

## Q13 — Formato da API key (T5)

**Decisão.** `evk_` + 32 bytes aleatórios em base64url. Guardada só como SHA-256, com índice único,
mostrada uma vez, revogável. O prefixo deixa a chave reconhecível por scanners de segredo.

## Q14 — Quem cadastra clientes e políticas?

**Problema.** Nenhum documento diz quem cria o primeiro cliente nem quem dispara a rotação.

**Decisão.** Um cliente com escopo `admin`, criado no primeiro start a partir de um token de uso único lido
de arquivo. O admin gerencia clientes, políticas e rotação, mas não lê valores de segredo.

## Q15 — O keyset em disco é texto em claro

**Decisão.** Aceito, como a ADR-0002 já assume. O start falha se o arquivo tiver permissão mais aberta
que `0400` ou se faltar uma chave que alguma linha referencia (falha fechada).

## Q16 — Quanto tempo a KEK antiga vive (questão aberta do threat model)

**Decisão.** Ela é desabilitada quando nenhuma linha a referencia e destruída 7 dias depois.

**Mudança pendente.** Fechar a questão aberta 2 do `docs/threat-model.md`.

## Q17 — Vazamento por superfícies do Spring (T7)

**Decisão.** Do Actuator, só `health` fica exposto; `heapdump`, `env` e `configprops`, nunca. Respostas de erro
são genéricas, e há teste que procura valores de segredo nos logs.

## Q18 — Prazo

**Mudança pendente.** A ADR-0002 fala em escopo de "dois meses"; o roadmap é de 5 semanas, até 24/01/2027.

## Q19 — Onde termina o TLS?

**Decisão.** No proxy ou na plataforma de hospedagem; a aplicação escuta HTTP só na rede interna.

**Mudança pendente.** Registrar isso na fronteira de confiança do `docs/threat-model.md`.

## Mudanças pendentes, em resumo

| Documento | Mudança | Origem |
|---|---|---|
| `docs/threat-model.md` | T3 separa rotação de rotina e incidente | Q1 |
| `docs/threat-model.md` | T6 com HMAC e âncora | Q2, Q3 |
| `docs/threat-model.md` | T9 com limite por IP antes da autenticação | Q12 |
| `docs/threat-model.md` | Fechar as duas questões abertas | Q8, Q16 |
| `docs/threat-model.md` | TLS na fronteira de confiança | Q19 |
| ADR-0002 | Fluxo de incidente separado da rotação; prazo de 5 semanas | Q1, Q18 |
| ADR nova | Auditoria: HMAC, âncora, concorrência, falha fechada | Q2–Q6 |
