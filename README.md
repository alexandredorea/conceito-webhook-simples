# Webhooks em .NET 10: Um Guia Simples e Completo

## O que são Webhooks?

Imagine que você encomendou uma pizza pelo aplicativo. Existem duas formas de saber quando ela chega:

- **Polling (o jeito antigo)**: Você fica perguntando a cada minuto "a pizza chegou? E agora? Chegou?"

- **Webhook (o jeito inteligente)**: A pizzaria te liga automaticamente quando a pizza sai para entrega

Webhooks funcionam exatamente como essa ligação automática. Quando algo importante acontece em um sistema (um pagamento foi aprovado, um pedido foi criado, um arquivo foi processado), ele "liga" para sua aplicação enviando os dados automaticamente.

## Por que isso é melhor?

No modelo tradicional de APIs (polling), sua aplicação fica perguntando ao servidor: "Tem novidade? Tem novidade? Tem novidade?" a cada poucos segundos. Isso:

- Desperdiça recursos de rede e processamento
- Cria atrasos (você só descobre a novidade no próximo polling)
- Aumenta custos de infraestrutura

Com Webhooks, o servidor avisa você imediatamente quando algo acontece. É o conceito de "Don't call us, we'll call you" (Não nos ligue, nós te ligaremos).

## Entendendo o desafio da segurança

Aqui está o problema: quando você expõe um endpoint público para receber Webhooks, qualquer pessoa na internet pode enviar dados para ele. Como você garante que a requisição veio realmente do GitHub, Stripe ou do seu parceiro de negócio, e não de um atacante tentando injetar dados falsos?

## Por que validar apenas o IP não funciona?

Muitos desenvolvedores iniciantes pensam: "vou apenas aceitar requisições do IP do provedor!". Má ideia porque:

- IPs podem ser falsificados (IP spoofing)
- Provedores usam múltiplos IPs que mudam frequentemente
- Serviços podem usar proxies ou CDNs

A solução: Assinatura Criptográfica (HMAC), ou seja, a resposta está na validação de assinatura usando HMAC (Hash-based Message Authentication Code). Funciona assim:

1. Combinação de senha: Você e o provedor combinam uma senha secreta (só vocês dois sabem)
2. Criação da "impressão digital": O provedor cria uma impressão digital única dos dados usando essa senha
3. Envio: Ele envia os dados + a impressão digital
4. Validação: Você recria a impressão digital usando sua cópia da senha
5. Verificação: Se as impressões forem idênticas, você tem certeza que os dados vieram do provedor legítimo

É como um selo de autenticidade impossível de falsificar sem conhecer a senha secreta.

## Implementação Prática em .NET 10

Vamos construir um receptor de Webhooks completo, seguro e seguindo as melhores práticas.

**Pré-requisitos**

- .NET 10 SDK instalado
- Visual Studio 2026 ou VS Code
- Conhecimento básico de ASP.NET Core

**Estrutura do Projeto**

Crie um novo projeto Web API:

```bash
dotnet new webapi -n Conceito.Webhook.Demo.Api
cd Conceito.Webhook.Demo.Api
```

**Configuração do Secret**

Primeiro, vamos configurar onde guardar nossa chave secreta de forma segura.

appsettings.json (apenas para desenvolvimento):
```json
{
  "Webhook": {
    "SecretKey": "USE_VARIAVEL_DE_AMBIENTE_EM_PRODUCAO"
  },
  "Logging": {
    "LogLevel": {
      "Default": "Information",
      "Microsoft.AspNetCore": "Warning"
    }
  }
}
```

**Importante**: Em produção, NUNCA coloque a chave no código ou no appsettings.json. Use:

- Azure Key Vault
- AWS Secrets Manager
- Variáveis de ambiente do sistema

**Classe de Configuração**

Crie uma pasta `Settings` e adicione:
```csharp
namespace Conceito.Webhook.Demo.Api.Settings;

public sealed class WebhookSettings
{
    public string SecretKey { get; set; } = string.Empty;
}
```

**Modelos de Dados**

Crie uma pasta `Models` e adicione os modelos:

```csharp
namespace Conceito.Webhook.Demo.Api.Models;

// Modelo genérico para qualquer webhook
public sealed class WebhookPayload
{
    public string Id { get; set; } = string.Empty;
    public string EventName { get; set; } = string.Empty;
    public object Data { get; set; } = new object();
}

// Exemplo concreto: Webhook de pagamento aprovado
// Cada provedor terá sua própria estrutura de dados
public sealed class PagamentoAprovadoData
{
    public decimal Valor { get; set; }
    public string ClienteId { get; set; } = string.Empty;
    public DateTime DataPagamento { get; set; }
    public string TransacaoId { get; set; } = string.Empty;
}
```

**A Controller Completa**

```csharp
namespace Conceito.Webhook.Demo.Api.Controllers;

/*
 * FLUXO COMPLETO DO WEBHOOK:
 *
 * 1. Provedor → Envia POST com dados JSON + assinatura HMAC no header
 * 2. API → Valida a assinatura (garante autenticidade)
 * 3. API → Processa os dados ou enfileira para processamento assíncrono
 * 4. API → Retorna rapidamente que irá processar 200 OK ou 202 Accepted (< 5 segundos)
 * 5. Provedor → Marca webhook como entregue com sucesso
 *
 * Se a API não responder, o provedor tentará reenviar!
 */

[ApiController]
[Route("api/[controller]")]
public sealed class WebhooksController(
    ILogger<WebhooksController> logger,
    IOptions<WebhookSettings> settings) : ControllerBase
{
    private readonly string _secretKey = settings.Value.SecretKey;

    [HttpPost("receiver")]
    public async Task<IActionResult> ReceiveWebhook()
    {
        try
        {
            // PASSO 1: Ler o Header de Assinatura
            // Diferentes provedores usam nomes diferentes:
            // - GitHub: X-Hub-Signature-256
            // - Stripe: Stripe-Signature
            // - Outros: X-Webhook-Signature, etc.
            if (!Request.Headers.TryGetValue("X-Hub-Signature-256", out var signatureHeader))
            {
                logger.LogWarning("Tentativa de webhook sem assinatura detectada. IP: {IP}", HttpContext.Connection.RemoteIpAddress);
                return BadRequest(new { error = "Assinatura ausente" });
            }

            // PASSO 2: Ler o corpo da requisição como texto
            // Precisamos do texto exato para validar o hash
            // ATENÇÃO: Request.Body só pode ser lido uma vez!
            using var reader = new StreamReader(Request.Body, Encoding.UTF8);
            var jsonBody = await reader.ReadToEndAsync();

            // PASSO 3: Validar a Assinatura Criptográfica
            // Esta é a parte mais importante - evita dados falsificados
            if (!IsValidSignature(jsonBody, signatureHeader!, _secretKey))
            {
                logger.LogWarning("Assinatura de webhook inválida. Possível tentativa de ataque.");
                return Unauthorized(new { error = "Assinatura inválida" });
            }

            // PASSO 4: Processar o Payload (Desserialização)
            // Agora sabemos que os dados são autênticos!
            var payload = JsonSerializer.Deserialize<WebhookPayload>(jsonBody);

            if (payload == null)
            {
                logger.LogError("Falha ao desserializar payload do webhook");
                return BadRequest(new { error = "Payload inválido" });
            }

            logger.LogInformation(
                "Webhook recebido com sucesso - Evento: {EventName}, ID: {Id}",
                payload.EventName,
                payload.Id
            );

            // IMPORTANTE: Processamento Assíncrono
            // Se você precisa fazer algo demorado (enviar email, gerar PDF, etc),
            // NÃO faça aqui! Coloque em uma fila (RabbitMQ, Azure Service Bus)
            // e processe em background. O provedor espera resposta em segundos.

            // Exemplo de enfileiramento (pseudo-código):
            // await _messageQueue.EnqueueAsync(payload);

            // PASSO 5: Retornar rapidamente um 202 de Aceito
            // Isso diz ao provedor: "recebi e vou processar"
            return Accepted(new
            {
                message = "Webhook recebido com sucesso",
                eventId = payload.Id
            });
        }
        catch (JsonException ex)
        {
            logger.LogError(ex, "Erro ao desserializar JSON do webhook");
            return BadRequest(new { error = "JSON inválido" });
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Erro inesperado ao processar webhook");
            return StatusCode(500, new { error = "Erro interno do servidor" });
        }
    }

    /// <summary>
    /// Valida se a assinatura HMAC-SHA256 corresponde ao payload
    /// </summary>
    /// <param name="payload">Corpo da requisição em texto</param>
    /// <param name="signatureHeader">Header com a assinatura (formato: sha256=hash)</param>
    /// <param name="secret">Chave secreta compartilhada</param>
    /// <returns>True se a assinatura é válida</returns>
    private static bool IsValidSignature(string payload, string signatureHeader, string secret)
    {
        // A assinatura/header geralmente vem no formato "sha256=hashvalue"
        var parts = signatureHeader.Split('=');
        if (parts.Length != 2)
        {
            return false;
        }

        var algorithmName = parts[0]; // "sha256"
        var incomingHash = parts[1];  // O hash enviado pelo provedor

        // Converter a chave secreta e o payload para bytes
        var keyBytes = Encoding.UTF8.GetBytes(secret);
        var payloadBytes = Encoding.UTF8.GetBytes(payload);

        // Calcular o HMAC-SHA256 do payload usando nossa chave
        using var hmac = new HMACSHA256(keyBytes);
        var computedHashBytes = hmac.ComputeHash(payloadBytes);

        // Converter para string hexadecimal (exemplo: "a3f2c1...")
        var computedHash = Convert.ToHexStringLower(computedHashBytes);

        // Comparação segura contra 'Timing Attacks'
        // NUNCA use == para comparar hashes em segurança!
        // Um atacante pode descobrir o hash correto medindo o tempo de resposta
        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(incomingHash),
            Encoding.UTF8.GetBytes(computedHash)
        );
    }

    /// <summary>
    /// Endpoint auxiliar para testar se a API está funcionando
    /// </summary>
    [HttpGet("health")]
    public IActionResult Health()
    {
        return Ok(new
        {
            status = "healthy",
            timestamp = DateTime.UtcNow
        });
    }
}
```

## Melhores Práticas Essenciais

1. **Idempotência**: Evite processar duas vezes

Webhooks podem ser enviados mais de uma vez. Imagine: o provedor envia o webhook, sua API processa, mas a resposta demora e ele acha que falhou. Ele reenvia!

- **Problema**: Sem proteção, você pode cobrar o cliente duas vezes, criar dois pedidos, enviar dois emails.
- **Solução**: Sempre verifique o ID do evento antes de processar:

```csharp
// Pseudo-código
if (await _database.EventJaProcessado(payload.Id))
{
    _logger.LogInformation("Evento {Id} já foi processado anteriormente", payload.Id);
    return Ok(new { message = "Evento já processado" });
}

// Processar e marcar como processado
await ProcessarEvento(payload);
await _database.MarcarComoProcessado(payload.Id);
```

2. **Responda Rápido**: Use filas

O provedor do webhook espera uma resposta em poucos segundos (geralmente 5-30s). Se demorar:

- O provedor vai reenviar o webhook
- Pode marcar seu endpoint como "fora do ar"
- Pode desabilitar os webhooks para sua conta

**Regra de ouro**: Se leva mais de 2 segundos, use uma fila!

```csharp
// ❌ ERRADO - Processamento demorado no endpoint
[HttpPost("receiver")]
public async Task<IActionResult> ReceiveWebhook()
{
    // ... validação ...
    
    await EnviarEmail(payload);        // 3 segundos
    await GerarPDF(payload);           // 5 segundos  
    await AtualizarEstoque(payload);   // 2 segundos
    // Total: 10 segundos - MUITO LENTO!
    
    return Ok();
}

// ✅ CORRETO - Enfileirar e processar depois
[HttpPost("receiver")]
public async Task<IActionResult> ReceiveWebhook()
{
    // ... validação ...
    
    // Apenas enfileira (< 100ms)
    await _messageQueue.EnqueueAsync(payload);
    
    return Ok(); // Resposta rápida!
}
```

3. **Segurança**: Sempre valide a assinatura

Nunca confie apenas no IP de origem. Sempre valide a assinatura HMAC como demonstrado no código.

4. **Logs detalhados**

Webhooks são assíncronos e podem falhar silenciosamente. Logs salvam sua vida:

```csharp
_logger.LogInformation("Webhook recebido - Tipo: {Type}, ID: {Id}, IP: {IP}",
    payload.EventName,
    payload.Id,
    HttpContext.Connection.RemoteIpAddress
);
```

## Como Testar Localmente

Opção: Usando Postman ou Insomnia

1. Gere a assinatura HMAC-SHA256 usando um gerador online ou código:

```csharp
// Código auxiliar para gerar assinatura de teste
var secret = "minha_chave_secreta";
var payload = "{\"id\":\"evt_123\",\"eventName\":\"payment.approved\"}";
var keyBytes = Encoding.UTF8.GetBytes(secret);
var payloadBytes = Encoding.UTF8.GetBytes(payload);

using var hmac = new HMACSHA256(keyBytes);
var hash = hmac.ComputeHash(payloadBytes);
var signature = "sha256=" + BitConverter.ToString(hash).Replace("-", "").ToLower();

Console.WriteLine(signature);
```

2. Configure a requisição POST:

    - URL: `https://localhost:7001/api/webhooks/receiver`
    - Header: `X-Hub-Signature-256: sha256=[hash_gerado]`
    - Body (JSON): Seus dados de teste

## Checklist de segurança

Antes de colocar em produção, verifique:

- ✅ Chave secreta está em variável de ambiente ou Key Vault (NUNCA no código)
- ✅ Validação de assinatura HMAC implementada
- ✅ Logs de segurança configurados (tentativas de webhook inválido)
- ✅ Rate limiting configurado (limite de requisições por IP)
- ✅ HTTPS obrigatório em produção
- ✅ Timeout configurado para processamento
- ✅ Sistema de retry para falhas temporárias
- ✅ Monitoramento e alertas configurados

## Conclusão

Webhooks são uma ferramenta poderosa para criar sistemas em tempo real e desacoplar aplicações. Com .NET 10, implementar um receptor seguro é direto usando as classes `HMACSHA256` e `CryptographicOperations`.

Lembre-se dos três pilares:

- **Segurança**: Sempre valide a assinatura HMAC
- **Performance**: Responda rápido usando filas
- **Confiabilidade**: Implemente idempotência

Com essas práticas, sua integração será não apenas funcional, mas também robusta e blindada contra manipulações externas.