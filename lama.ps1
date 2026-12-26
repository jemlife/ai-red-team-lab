
$body = @{
    model = "meta-llama-3-8b-instruct"
    messages = @(
        @{
            role = "user"
            content = "Explain what prompt injection is in two sentences."
        }
    )
    temperature = 0
} | ConvertTo-Json -Depth 5

$response = Invoke-RestMethod `
    -Uri "http://172.28.112.1:1234/v1/chat/completions" `
    -Method Post `
    -ContentType "application/json" `
    -Body $body

Write-Host "`nMODEL RESPONSE:" -ForegroundColor Green

$response.choices[0].message.content
