using Conceito.Webhook.Demo.Api.Models;
using Conceito.Webhook.Demo.Api.Settings;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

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