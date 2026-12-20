# ADR-0002: Armazenamento e rotação da chave mestra

- Status: aceita
- Data: 2026-12

## Contexto

A chave mestra (KEK) decifra todas as data keys. Onde ela mora decide o que um
atacante precisa roubar. Um KMS de nuvem ou um HSM de verdade é a resposta de produção, mas
acrescenta custo e configuração que não cabem no prazo de cinco semanas do projeto, até 24/01/2027.

## Decisão

1. A KEK é um **keyset do Tink** carregado na inicialização a partir de um **arquivo cujo caminho vem
   de uma variável de ambiente** (`VAULT_MASTER_KEYSET_PATH`).
   - Desenvolvimento local: um keyset gerado por script numa pasta ignorada pelo git.
   - Ambiente implantado: o arquivo secreto / secret mount da plataforma de hospedagem.
   - A KEK **nunca** é guardada no banco, no `application.yml` nem no repositório.
   - O arquivo precisa ter permissão `0400` (leitura só pelo dono). O start **falha fechado** se a
     variável não existir, se o arquivo não existir, se a permissão for mais aberta, se o keyset for
     inválido ou se faltar uma chave que alguma linha do banco referencia.
   - **O cofre nunca escreve o keyset.** Quem cria e altera o arquivo é o operador, com um script;
     o cofre só lê, na inicialização. Assim a aplicação nunca tem permissão de escrita sobre a KEK.
2. O acesso à KEK passa por uma porta do domínio, `MasterKeyProvider`.
   A implementação baseada em arquivo é um adapter; um adapter de KMS de nuvem pode entrar
   depois sem tocar no domínio.
3. A **rotação de rotina** usa os keysets multichave do Tink:
   - O operador adiciona uma chave nova ao keyset da KEK com o script, promove-a a **primária** e
     reinicia o cofre, que passa a ler o keyset com as duas chaves.
   - DEKs novas passam a ser embrulhadas com a nova primária na hora.
   - Um job em segundo plano **re-embrulha as DEKs existentes** em lotes, registrando o id da chave da KEK em cada linha.
   - Quando nenhuma linha referencia mais o id da chave antiga, a chave antiga é desabilitada e
     destruída **7 dias** depois, carência que permite restaurar um backup recente.
   - A rotação é idempotente e retomável: um reinício continua das linhas ainda não re-embrulhadas.
   - **Custo:** proporcional ao número de DEKs, que são pequenas. Os ciphertexts dos segredos não mudam.
4. A **resposta a incidente** é uma operação separada, para quando a KEK pode ter vazado:
   - Re-embrulhar não basta: quem tem a KEK antiga e um dump do banco já tem as DEKs em claro, e
     as DEKs não mudam na rotação de rotina.
   - Uma chave nova é promovida a primária, como na rotação.
   - Para cada versão viva, o cofre decifra o valor, gera uma **DEK nova**, recifra e embrulha com a nova KEK.
   - Ao final, devolve a lista de caminhos afetados, para que os donos troquem os valores na origem:
     um valor que pode ter sido lido deve ser tratado como vazado.
   - A chave comprometida é destruída assim que nenhuma linha a referencia, **sem a carência** da
     rotação de rotina: mantê-la só serviria a quem a roubou. Backups anteriores ao incidente ficam
     ilegíveis, e isso é aceito.
   - Também é retomável, e início e fim entram na trilha de auditoria.
   - **Custo:** proporcional ao volume de dados, porque todo valor vivo é recifrado.

## Consequências

- ✅ Um vazamento do banco sozinho não basta: o atacante também precisa do arquivo do keyset (ameaça T1).
- ✅ Rotação sem downtime: as leituras funcionam durante a rotação porque o keyset tem as duas chaves (ameaça T3).
- ✅ Um comprometimento da KEK tem resposta definida, que invalida as DEKs vazadas (ameaça T3).
- ✅ Configuração insegura do keyset é recusada antes de atender qualquer requisição.
- ✅ Caminho claro de evolução para KMS/HSM pela porta.
- ⚠️ Quem consegue ler o arquivo do keyset e o banco lê tudo. Aceito e
  declarado como fora de escopo no modelo de ameaças.
- ⚠️ O arquivo do keyset precisa de backup separado: perdê-lo significa perder todos os segredos.

## Alternativas consideradas

- **KMS de nuvem desde o primeiro dia** — rejeitada por escopo e custo; mantida possível pela porta.
- **KEK numa variável de ambiente (valor bruto)** — rejeitada: variáveis de ambiente vazam fácil
  (listagem de processos, crash dumps, endpoints de debug). Um caminho de arquivo é uma exposição menor.
- **KEK derivada de uma passphrase do operador na inicialização** — rejeitada: exige unseal
  manual a cada reinício, o que complica o deploy para pouco ganho nesta escala.

## Histórico

| Data | Mudança | Origem |
|---|---|---|
| 12/2026 | Decisão original. | — |
| 20/12/2026 | Resposta a incidente separada da rotação de rotina, com o custo de cada uma. | Questionamento da Fase 2, Q1 |
| 20/12/2026 | Permissão `0400` do keyset e falha fechada no start. | Questionamento da Fase 2, Q15 |
| 20/12/2026 | Carência de 7 dias antes de destruir a chave antiga. | Questionamento da Fase 2, Q16 |
| 20/12/2026 | Prazo corrigido de "dois meses" para cinco semanas, até 24/01/2027. | Questionamento da Fase 2, Q18 |
| 20/12/2026 | O cofre nunca escreve o keyset: o operador o cria e rotaciona com um script e reinicia o cofre. | Pergunta aberta no PR #31, decidida no #12 |
