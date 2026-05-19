# Sentinel/Defender XDR 連携リファレンス (外部エクスポート用)

## 調査の方針
- 指定がない場合には過去2週間分のログを分析対象とする


## 1. インシデント番号の対応関係

### 1.1 番号の種類

- **Defender XDR インシデント番号**: `ProviderIncidentId`
  - Defender XDR ポータル (`https://security.microsoft.com/incidents/<id>`) で使用
  - 例: `104`
  
- **Sentinel インシデント番号**: `IncidentNumber`
  - Sentinel ワークスペース内での通番
  - 例: `12`

### 1.2 表記規約

**Defender XDR 番号を主として使用**し、Sentinel 番号は補助として併記：

- 単体表記: `XDR #104`
- 併記: `XDR #104 (Sentinel #12)`
- ファイル/ドキュメント識別子: `xdr-104`

### 1.3 マッピング取得クエリ (KQL)

```kusto
SecurityIncident
| where TimeGenerated >= ago(30d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where ProviderName == "Microsoft XDR"
| project 
    XdrIncidentId = ProviderIncidentId, 
    SentinelIncidentNumber = IncidentNumber, 
    Title, 
    Severity, 
    Status
```

### 1.4 例外ケース

`ProviderName != "Microsoft XDR"` (他コネクタ由来) の場合は Sentinel `IncidentNumber` を主として使用。

---

## 2. カスタムログテーブル

### 2.1 `GatewayTraffic_CL`

**用途**: ファイアウォール/プロキシのトラフィックログ (CEF 形式)

**スキーマ**:
| カラム | 型 | 説明 |
| --- | --- | --- |
| `TimeGenerated` | datetime | イベント発生時刻 |
| `DeviceVendor` | string | デバイスベンダー名 |
| `DeviceProduct` | string | 製品名 |
| `DeviceEventClassID` | string | イベント分類 ID |
| `Activity` | string | アクティビティ名 |
| `LogSeverity` | int | ログ重要度 |
| `SourceIP` | string | 送信元 IP アドレス |
| `DestinationIP` | string | 宛先 IP アドレス |
| `DestinationPort` | int | 宛先ポート番号 |
| `SentBytes` | long | 送信バイト数 |
| `ReceivedBytes` | long | 受信バイト数 |
| `Protocol` | string | プロトコル (TCP/UDP 等) |
| `DeviceAction` | string | デバイスアクション (allow/deny 等) |
| `Message` | string | メッセージ詳細 |

**クエリ例**:
```kusto
GatewayTraffic_CL
| where TimeGenerated >= ago(24h)
| where DeviceAction == "deny"
| summarize Count=count() by DestinationIP, DestinationPort
| order by Count desc
```

### 2.2 `VPNAuthEvents_CL`

**用途**: VPN 認証イベント (CEF 形式)

**スキーマ**:
| カラム | 型 | 説明 |
| --- | --- | --- |
| `TimeGenerated` | datetime | イベント発生時刻 |
| `DeviceVendor` | string | デバイスベンダー名 |
| `DeviceProduct` | string | 製品名 |
| `DeviceEventClassID` | string | イベント分類 ID |
| `Activity` | string | アクティビティ名 |
| `LogSeverity` | int | ログ重要度 |
| `SourceIP` | string | 接続元 IP アドレス |
| `SourceUserName` | string | ユーザー名 |
| `EventOutcome` | string | 認証結果 (success/failure 等) |
| `DeviceAction` | string | デバイスアクション |
| `Message` | string | メッセージ詳細 |

**クエリ例**:
```kusto
VPNAuthEvents_CL
| where TimeGenerated >= ago(7d)
| where EventOutcome == "failure"
| summarize FailedAttempts=count() by SourceUserName, SourceIP
| where FailedAttempts > 5
| order by FailedAttempts desc
```

---

## 3. 標準テーブルとの連携

### 3.1 VPN 認証とユーザーアクティビティの相関

```kusto
let vpnLogins = VPNAuthEvents_CL
    | where TimeGenerated >= ago(1d)
    | where EventOutcome == "success"
    | project VpnTime=TimeGenerated, UserPrincipalName=SourceUserName, VpnSourceIP=SourceIP;
SigninLogs
| where TimeGenerated >= ago(1d)
| join kind=inner vpnLogins on UserPrincipalName
| where abs(datetime_diff('minute', TimeGenerated, VpnTime)) < 10
| project TimeGenerated, UserPrincipalName, VpnSourceIP, SigninIP=IPAddress, AppDisplayName
```

### 3.2 ゲートウェイトラフィックとエンドポイント通信の相関

```kusto
let suspiciousIPs = GatewayTraffic_CL
    | where TimeGenerated >= ago(1h)
    | where DeviceAction == "deny"
    | distinct DestinationIP;
DeviceNetworkEvents
| where TimeGenerated >= ago(1h)
| where RemoteIP in (suspiciousIPs)
| project TimeGenerated, DeviceName, RemoteIP, RemotePort, InitiatingProcessFileName
```

---

**Last updated**: 2026-05-19
