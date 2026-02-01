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