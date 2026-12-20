# ADR-0004: Trilha de auditoria com cadeia de HMAC e âncora no log

- Status: aceita
- Data: 2026-12-20

## Contexto

A trilha de auditoria é a evidência de quem acessou o quê (ameaça T6). Um dos atacantes do modelo
é o **insider com escrita no banco**: ele quer apagar ou editar a entrada que mostra o seu acesso.

A primeira versão do modelo de ameaças previa uma *hash chain*: cada entrada guarda o SHA-256 da
anterior, e um endpoint detecta quebras. Isso não resiste a esse atacante. SHA-256 não tem segredo,
então quem escreve no banco apaga uma linha e **recalcula a cadeia inteira** com um script de
poucas linhas; o endpoint continua dizendo "íntegra".

Mesmo com elos impossíveis de forjar, sobra um ataque: apagar as **últimas** entradas. O que fica
continua sendo uma cadeia válida, só mais curta.

## Decisão

1. **Elos com HMAC.** Cada entrada guarda o MAC da anterior e o seu próprio:
   `mac = HMAC-SHA256(chave, bytes canônicos da entrada || mac anterior)`. A primeira entrada usa um
   valor inicial fixo no lugar do MAC anterior. Os bytes canônicos cobrem sequência, horário,
   cliente, operação, caminho, versão e resultado, numa codificação sem ambiguidade.
2. **Chave própria, fora do banco.** Um keyset Tink `HMAC_SHA256`, separado do keyset da KEK, lido do
   arquivo apontado por `VAULT_AUDIT_KEYSET_PATH`, com as mesmas regras da ADR-0002: permissão `0400`
   e start que falha fechado. A implementação fica em `adapters.out.crypto`, atrás de uma porta do domínio
   (ADR-0003, regra 6).
3. **Topo da cadeia travado.** Uma linha única guarda a última sequência e o último MAC. Cada gravação
   de auditoria a trava com `SELECT … FOR UPDATE` na **mesma transação** da operação auditada, lê o
   MAC anterior, grava a entrada e avança o topo.
4. **Falha fechada.** Se a entrada de auditoria não puder ser gravada, a transação inteira é desfeita
   e a operação é negada. Isso vale para leituras: um segredo nunca é entregue sem rastro.
5. **Âncora no log.** A cada hora, e no desligamento do cofre, uma linha estruturada
   `audit checkpoint seq=<n> head=<mac>` vai para o log da aplicação, que é coletado pela plataforma
   de logs, fora do alcance de quem controla o banco.
6. **Verificação contra um checkpoint.** Um endpoint recebe um checkpoint tirado do log (`seq` e `head`),
   recalcula a cadeia desde o início e responde "íntegra" ou a primeira posição quebrada. A cadeia é
   considerada adulterada se algum elo não bater ou se a entrada `seq` do checkpoint não existir mais,
   ou não tiver o MAC `head`. Só credenciais com escopo `admin` chamam a verificação: ela percorre a
   cadeia inteira e não deve ficar ao alcance de qualquer cliente.

## Consequências

- ✅ Editar, apagar ou inserir uma entrada no meio exige a chave do HMAC, que não está no banco (T6).
- ✅ Apagar as últimas entradas é detectado contra o último checkpoint publicado.
- ✅ Uma operação nunca acontece sem rastro.
- ⚠️ **As gravações de auditoria ficam em série**, porque todas passam pela linha do topo. Com uma
  instância e o volume deste projeto, o custo é pequeno; com muita escrita concorrente, a linha do topo
  vira gargalo. Aceito.
- ⚠️ Uma falha do banco ao gravar a auditoria torna o cofre indisponível para aquela operação.
  Disponibilidade é trocada por rastreabilidade, de propósito.
- ⚠️ Entre dois checkpoints existe uma janela: as entradas da última hora podem ser cortadas sem que
  um checkpoint anterior as cubra. A janela é configurável. Uma queda abrupta do processo pula o
  checkpoint de desligamento e alarga a janela até o próximo checkpoint depois de voltar.
- ⚠️ A verificação recalcula a cadeia inteira, em tempo linear no número de entradas. Suficiente aqui;
  checkpoints intermediários permitiriam verificar só o trecho novo.
- ⚠️ A chave do HMAC pode ser rotacionada (o MAC do Tink carrega o id da chave), mas uma chave antiga
  nunca pode ser destruída enquanto houver entradas que ela autentica.
- ⚠️ Quem tem o banco **e** o keyset da auditoria, ou o banco **e** o pipeline de logs, consegue
  reescrever a cadeia ou a âncora. Declarado fora de escopo no modelo de ameaças.

## Alternativas consideradas

- **SHA-256 simples encadeado** — rejeitada: qualquer pessoa com escrita no banco recalcula a cadeia.
- **Só HMAC, sem âncora** — rejeitada: não detecta o corte das últimas entradas.
- **Só permissão no banco** (usuário da aplicação apenas com `INSERT`) — rejeitada como mitigação
  principal: barra a aplicação, mas não um DBA com superusuário, que é justamente o atacante. Continua
  sendo uma boa prática complementar.
- **Âncora num serviço externo** (bucket com object lock, transparency log público) — mais forte, mas
  traz cloud e credenciais que ficaram fora do escopo. O log da aplicação já sai do processo para um
  sistema com outro dono, sem dependência nova.
- **Âncora numa tabela separada do mesmo banco** — rejeitada: o atacante edita as duas tabelas.
- **Fila assíncrona para gravar a auditoria** — resolveria a ordem sem travar o topo, mas separa a
  auditoria da transação da operação e quebra a falha fechada.

## Histórico

| Data | Mudança | Origem |
|---|---|---|
| 20/12/2026 | Decisão original. | Questionamento da Fase 2, Q2 a Q6 |
