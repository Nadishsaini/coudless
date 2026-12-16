$ErrorActionPreference = "Stop"

$port = 4173
if ($env:PORT) {
  $parsedPort = 0
  if ([int]::TryParse($env:PORT, [ref]$parsedPort) -and $parsedPort -ge 1 -and $parsedPort -le 65535) {
    $port = $parsedPort
  } else {
    throw "PORT must be a valid TCP port between 1 and 65535."
  }
}

$publicDirectory = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "public"))
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add("http://127.0.0.1:$port/")
$queues = @{}
$packetIds = @{}
$packetTtlMs = 5 * 60 * 1000
$maxPacketsPerDevice = 100
$maxTotalPackets = 256
$maxBodyBytes = 256 * 1024

$mimeTypes = @{
  ".css" = "text/css; charset=utf-8"
  ".html" = "text/html; charset=utf-8"
  ".js" = "text/javascript; charset=utf-8"
  ".json" = "application/json; charset=utf-8"
}

function Send-Bytes($Response, [int]$Status, [string]$ContentType, [byte[]]$Bytes, [bool]$HeadOnly = $false) {
  $Response.StatusCode = $Status
  $Response.ContentType = $ContentType
  $Response.Headers["Cache-Control"] = "no-store"
  $Response.Headers["X-Content-Type-Options"] = "nosniff"
  $Response.ContentLength64 = $Bytes.Length
  if (-not $HeadOnly -and $Bytes.Length -gt 0) {
    $Response.OutputStream.Write($Bytes, 0, $Bytes.Length)
  }
}

function Send-Json($Response, [int]$Status, $Body) {
  $json = ConvertTo-Json -InputObject $Body -Depth 10 -Compress
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
  Send-Bytes $Response $Status "application/json; charset=utf-8" $bytes
}

function Read-Json($Request) {
  if ($Request.ContentLength64 -gt $maxBodyBytes) {
    throw "Request body is too large."
  }
  $memory = New-Object System.IO.MemoryStream
  try {
    $buffer = New-Object byte[] 8192
    while (($read = $Request.InputStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
      if ($memory.Length + $read -gt $maxBodyBytes) {
        throw "Request body is too large."
      }
      $memory.Write($buffer, 0, $read)
    }
    $text = [System.Text.Encoding]::UTF8.GetString($memory.ToArray())
    return ConvertFrom-Json -InputObject $text
  } finally {
    $memory.Dispose()
  }
}

function Read-VaultFile([string]$Name, $Fallback) {
  $filename = Join-Path $PSScriptRoot $Name
  if (-not (Test-Path -LiteralPath $filename)) {
    return $Fallback
  }
  try {
    return Get-Content -LiteralPath $filename -Raw | ConvertFrom-Json
  } catch {
    throw "$Name contains invalid JSON or cannot be read."
  }
}

function Convert-ToJsonArray($Value) {
  $items = New-Object System.Collections.ArrayList
  if ($null -eq $Value) {
    return ,$items
  }
  if ($Value.PSObject.Properties["value"] -and $Value.PSObject.Properties["Count"]) {
    $Value = $Value.value
  }
  foreach ($item in @($Value)) {
    [void]$items.Add($item)
  }
  return ,$items
}

function Read-VaultBundle {
  $chats = New-Object System.Collections.ArrayList
  $chatsDirectory = Join-Path $PSScriptRoot "chats"
  if (Test-Path -LiteralPath $chatsDirectory) {
    foreach ($filename in Get-ChildItem -LiteralPath $chatsDirectory -Filter "*.json" -File) {
      try {
        [void]$chats.Add((Get-Content -LiteralPath $filename.FullName -Raw | ConvertFrom-Json))
      } catch {
        throw "The chats directory contains invalid data."
      }
    }
  }
  $contactArray = Convert-ToJsonArray (Read-VaultFile "contacts.json" @())
  $messageArray = Convert-ToJsonArray (Read-VaultFile "messages.json" @())
  return @{
    users = Read-VaultFile "users.json" $null
    contacts = $contactArray
    messages = $messageArray
    settings = Read-VaultFile "settings.json" @{ updatedAt = [DateTime]::MinValue.ToUniversalTime().ToString("o") }
    chats = $chats
  }
}

function Write-VaultBundle($Data) {
  foreach ($name in @("users.json", "contacts.json", "messages.json", "settings.json")) {
    $property = $name.Substring(0, $name.Length - 5)
    $value = $Data.$property
    if ($property -eq "contacts" -or $property -eq "messages") {
      $value = Convert-ToJsonArray $value
    }
    $filename = Join-Path $PSScriptRoot $name
    $json = ConvertTo-Json -InputObject $value -Depth 20
    [System.IO.File]::WriteAllText($filename, "$json`n")
  }
  $chatsDirectory = Join-Path $PSScriptRoot "chats"
  New-Item -ItemType Directory -Force -Path $chatsDirectory | Out-Null
  $contacts = Convert-ToJsonArray $Data.contacts
  $messages = Convert-ToJsonArray $Data.messages
  foreach ($contact in $contacts) {
    if (-not $contact.deviceId -or -not (Test-DeviceId $contact.deviceId)) {
      throw "Cannot save a conversation with an invalid Cloudless ID."
    }
    $chatMessages = Convert-ToJsonArray ($messages | Where-Object {
      $_.senderId -eq $contact.deviceId -or $_.recipientId -eq $contact.deviceId
    })
    $chat = @{
      deviceId = $contact.deviceId
      contact = $contact
      updatedAt = [DateTime]::UtcNow.ToString("o")
      messages = $chatMessages
    }
    $chatJson = ConvertTo-Json -InputObject $chat -Depth 20
    [System.IO.File]::WriteAllText((Join-Path $chatsDirectory "$($contact.deviceId).json"), "$chatJson`n")
  }
}

function Test-DeviceId($Value) {
  return ($Value -is [string]) -and ($Value -match '^CLD-[A-Z0-9-]{4,80}$')
}

function Remove-ExpiredPackets([long]$Now) {
  foreach ($deviceId in @($queues.Keys)) {
    $active = @($queues[$deviceId] | Where-Object { $_.expiresAt -gt $Now })
    if ($active.Count -gt 0) {
      $queues[$deviceId] = [System.Collections.Generic.List[object]]::new()
      foreach ($packet in $active) {
        $queues[$deviceId].Add($packet)
      }
    } else {
      $queues.Remove($deviceId)
    }
  }
  foreach ($id in @($packetIds.Keys)) {
    if ($packetIds[$id] -le $Now) {
      $packetIds.Remove($id)
    }
  }
}

function Serve-Static($Context, [string]$Pathname, [bool]$HeadOnly) {
  if ($Pathname -eq "/") {
    $Pathname = "/index.html"
  }
  $relativePath = [Uri]::UnescapeDataString($Pathname).TrimStart("/", "\")
  $filename = [System.IO.Path]::GetFullPath((Join-Path $publicDirectory $relativePath))
  $rootWithSeparator = $publicDirectory + [System.IO.Path]::DirectorySeparatorChar
  if (-not $filename.StartsWith($rootWithSeparator, [System.StringComparison]::OrdinalIgnoreCase)) {
    Send-Bytes $Context.Response 403 "text/plain; charset=utf-8" ([byte[]]@())
    return
  }
  if (-not [System.IO.File]::Exists($filename)) {
    Send-Bytes $Context.Response 404 "text/plain; charset=utf-8" ([byte[]]@())
    return
  }

  $extension = [System.IO.Path]::GetExtension($filename).ToLowerInvariant()
  $contentType = $mimeTypes[$extension]
  if (-not $contentType) {
    $contentType = "application/octet-stream"
  }
  $Context.Response.Headers["Content-Security-Policy"] = "default-src 'self'; connect-src 'self' https://*.supabase.co wss://*.supabase.co; img-src 'self' data:; style-src 'self' https://fonts.googleapis.com 'sha256-7WI9SPGWHcU9s2+HstLyLjvye0V/Glc+Z05vTJMavxI='; font-src 'self' https://fonts.gstatic.com; script-src 'self' https://cdn.jsdelivr.net; base-uri 'none'; frame-ancestors 'none'"
  $Context.Response.Headers["Referrer-Policy"] = "no-referrer"
  $bytes = [System.IO.File]::ReadAllBytes($filename)
  Send-Bytes $Context.Response 200 $contentType $bytes $HeadOnly
}

try {
  $listener.Start()
} catch {
  throw "Could not start the local relay on port $port. $($_.Exception.Message)"
}

Write-Host "Cloudless PowerShell relay: http://127.0.0.1:$port"
Write-Host "Press Ctrl+C to stop the relay."

try {
  while ($listener.IsListening) {
    $context = $listener.GetContext()
    $request = $context.Request
    $response = $context.Response
    $path = $request.Url.AbsolutePath

    try {
      if ($path -eq "/api/health" -and $request.HttpMethod -eq "GET") {
        Send-Json $response 200 @{ status = "ok"; storage = "usb-vault" }
      } elseif ($path -eq "/api/vault" -and $request.HttpMethod -eq "GET") {
        try {
          Send-Json $response 200 (Read-VaultBundle)
        } catch {
          Send-Json $response 500 @{ error = $_.Exception.Message }
        }
      } elseif ($path -eq "/api/vault" -and $request.HttpMethod -eq "POST") {
        try {
          $data = Read-Json $request
          if (-not $data.users -or -not ($data.contacts -is [array]) -or
              -not ($data.messages -is [array]) -or -not $data.settings) {
            Send-Json $response 400 @{ error = "Invalid vault data" }
          } else {
            Write-VaultBundle $data
            Send-Json $response 200 @{ saved = $true }
          }
        } catch {
          Send-Json $response 500 @{ error = $_.Exception.Message }
        }
      } elseif ($path -eq "/api/send" -and $request.HttpMethod -eq "POST") {
        try {
          $packet = Read-Json $request
          $expectedFields = @("body", "id", "recipientId", "senderId", "timestamp")
          $actualFields = @($packet.PSObject.Properties.Name | Sort-Object)
          $sortedExpected = @($expectedFields | Sort-Object)
          $fieldsMatch = ($actualFields.Count -eq $sortedExpected.Count) -and
            (($actualFields -join ",") -ceq ($sortedExpected -join ","))
          $parsedTimestamp = [DateTimeOffset]::MinValue
          $timestampValid = [DateTimeOffset]::TryParse(
            [string]$packet.timestamp,
            [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::AssumeUniversal,
            [ref]$parsedTimestamp
          )
          $valid = $fieldsMatch -and
            ($packet.id -is [string]) -and
            ($packet.id.Length -le 100) -and
            (Test-DeviceId $packet.senderId) -and
            (Test-DeviceId $packet.recipientId) -and
            ($packet.senderId -cne $packet.recipientId) -and
            $timestampValid -and
            ($packet.body -is [string]) -and
            -not [string]::IsNullOrWhiteSpace($packet.body) -and
            ($packet.body.Length -le 10000) -and
            ([System.Text.Encoding]::UTF8.GetByteCount($packet.body) -le 40000)

          if (-not $valid) {
            Send-Json $response 400 @{ error = "Invalid message packet" }
          } else {
            $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
            Remove-ExpiredPackets $now
            if (-not $packetIds.ContainsKey($packet.id)) {
              if (-not $queues.ContainsKey($packet.recipientId)) {
                $queues[$packet.recipientId] = [System.Collections.Generic.List[object]]::new()
              }
              $queue = $queues[$packet.recipientId]
              if ($queue.Count -ge $maxPacketsPerDevice) {
                Send-Json $response 429 @{ error = "Recipient relay queue is full" }
              } elseif ($packetIds.Count -ge $maxTotalPackets) {
                Send-Json $response 429 @{ error = "Relay is at capacity; try again later" }
              } else {
                $queue.Add(@{
                  id = $packet.id
                  senderId = $packet.senderId
                  recipientId = $packet.recipientId
                  timestamp = $packet.timestamp
                  body = $packet.body
                  expiresAt = $now + $packetTtlMs
                })
                $packetIds[$packet.id] = $now + $packetTtlMs
                Send-Json $response 202 @{ accepted = $true }
              }
            } else {
              Send-Json $response 202 @{ accepted = $true }
            }
          }
        } catch {
          $status = 400
          if ($_.Exception.Message -eq "Request body is too large.") {
            $status = 413
          }
          Send-Json $response $status @{ error = $_.Exception.Message }
        }
      } elseif ($path -eq "/api/poll" -and $request.HttpMethod -eq "GET") {
        $deviceId = $request.QueryString["deviceId"]
        if (-not (Test-DeviceId $deviceId)) {
          Send-Json $response 400 @{ error = "A valid deviceId is required" }
        } else {
          Remove-ExpiredPackets ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())
          $packets = @()
          if ($queues.ContainsKey($deviceId)) {
            $packets = @($queues[$deviceId] | ForEach-Object {
              @{
                id = $_.id
                senderId = $_.senderId
                recipientId = $_.recipientId
                timestamp = $_.timestamp
                body = $_.body
              }
            })
          }
          Send-Json $response 200 @{ packets = $packets }
        }
      } elseif ($path -eq "/api/ack" -and $request.HttpMethod -eq "POST") {
        try {
          $body = Read-Json $request
          $idsValid = ($body.ids -is [array]) -and
            ($body.ids.Count -le $maxPacketsPerDevice)
          if ($idsValid) {
            foreach ($id in $body.ids) {
              if (($id -isnot [string]) -or ($id.Length -gt 100)) {
                $idsValid = $false
                break
              }
            }
          }
          if (-not (Test-DeviceId $body.deviceId) -or -not $idsValid) {
            Send-Json $response 400 @{ error = "Invalid packet acknowledgement" }
          } else {
            $acknowledged = @{}
            foreach ($id in $body.ids) {
              $acknowledged[$id] = $true
            }
            $remaining = @()
            if ($queues.ContainsKey($body.deviceId)) {
              foreach ($packet in $queues[$body.deviceId]) {
                if ($acknowledged.ContainsKey($packet.id)) {
                  $packetIds.Remove($packet.id)
                } else {
                  $remaining += $packet
                }
              }
            }
            if ($remaining.Count -gt 0) {
              $queues[$body.deviceId] = [System.Collections.Generic.List[object]]::new()
              foreach ($packet in $remaining) {
                $queues[$body.deviceId].Add($packet)
              }
            } else {
              $queues.Remove($body.deviceId)
            }
            Send-Json $response 200 @{ acknowledged = $body.ids.Count }
          }
        } catch {
          $status = 400
          if ($_.Exception.Message -eq "Request body is too large.") {
            $status = 413
          }
          Send-Json $response $status @{ error = $_.Exception.Message }
        }
      } elseif ($request.HttpMethod -eq "GET" -or $request.HttpMethod -eq "HEAD") {
        Serve-Static $context $path ($request.HttpMethod -eq "HEAD")
      } else {
        Send-Json $response 405 @{ error = "Method not allowed" }
      }
    } catch {
      Write-Warning "Request failed: $($_.Exception.Message)"
      if (-not $response.OutputStream.CanWrite) {
        continue
      }
      try {
        Send-Json $response 500 @{ error = "Internal relay error" }
      } catch {
        Write-Warning "Could not write the error response: $($_.Exception.Message)"
      }
    } finally {
      $response.Close()
    }
  }
} finally {
  $listener.Stop()
  $listener.Close()
}
