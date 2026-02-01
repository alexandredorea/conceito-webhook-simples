using Conceito.Webhook.Demo.Api.Settings;

var builder = WebApplication.CreateBuilder(args);

// Adicionar configuração do Webhook
builder.Services.Configure<WebhookSettings>(
    builder.Configuration.GetSection("Webhook")
);

builder.Services.AddControllers();
builder.Services.AddOpenApi();

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.UseHttpsRedirection();
app.UseAuthorization();
app.MapControllers();

app.Run();