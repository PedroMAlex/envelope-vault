# ADR-0002: Armazenamento e rotação da chave mestra

- Status: aceita
- Data: 2026-12

## Contexto

A chave mestra (KEK) decifra todas as data keys. Onde ela mora decide o que um
atacante precisa roubar. Um KMS de nuvem ou um HSM de verdade é a resposta de produção, mas
acrescenta custo e configuração que não cabem no escopo de dois meses do projeto.

## Decisão

1. A KEK é um **keyset do Tink** carregado na inicialização a partir de um **arquivo cujo caminho vem
   de uma variável de ambiente** (`VAULT_MASTER_KEYSET_PATH`).
   - Desenvolvimento local: um keyset gerado por script numa pasta ignorada pelo git.
   - Ambiente implantado: o arquivo secreto / secret mount da plataforma de hospedagem.
   - A KEK **nunca** é guardada no banco, no `application.yml` nem no repositório.
2. O acesso à KEK passa por uma porta do domínio, `MasterKeyProvider`.
   A implementação baseada em arquivo é um adapter; um adapter de KMS de nuvem pode entrar
   depois sem tocar no domínio.
3. A **rotação** usa os keysets multichave do Tink:
   - Uma chave nova é adicionada ao keyset da KEK e promovida a **primária**.
   - DEKs novas passam a ser embrulhadas com a nova primária na hora.
   - Um job em segundo plano **re-embrulha as DEKs existentes** em lotes, registrando o id da chave da KEK em cada linha.
   - Quando nenhuma linha referencia mais o id da chave antiga, a chave antiga é desabilitada e depois destruída
     após um período de carência.
   - A rotação é idempotente e retomável: um reinício continua das linhas ainda não re-embrulhadas.

## Consequências

- ✅ Um vazamento do banco sozinho não basta: o atacante também precisa do arquivo do keyset (ameaça T1).
- ✅ Rotação sem downtime: as leituras funcionam durante a rotação porque o keyset tem as duas chaves (ameaça T3).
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
