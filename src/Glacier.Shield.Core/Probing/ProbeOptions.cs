namespace Glacier.Shield.Core.Probing;

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Glacier.Shield.Core.Compliance;
using Glacier.Shield.Core.Models;

public sealed class ProbeOptions
{
    public static readonly TimeSpan MinTimeout = TimeSpan.FromMilliseconds(500);
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(5);
    public static readonly TimeSpan MaxTimeout = TimeSpan.FromSeconds(30);

    public TimeSpan Timeout { get; init; } = DefaultTimeout;
    public string? SniHostName { get; init; }
    public bool CheckTls12Fallback { get; init; }

    public void Validate()
    {
        if (Timeout < MinTimeout || Timeout > MaxTimeout)
        {
            throw new ArgumentOutOfRangeException(
                nameof(Timeout),
                $"Probe timeout must be within [{MinTimeout.TotalMilliseconds:F0} ms, {MaxTimeout.TotalSeconds:F0} s].");
        }
    }
}

internal static class ProbeNetworkHelper
{
    public static async Task<Socket> ConnectTcpAsync(string host, ushort port, CancellationToken ct)
    {
        if (IPAddress.TryParse(host, out IPAddress? literalIp))
        {
            var socket = new Socket(literalIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(new IPEndPoint(literalIp, port), ct).ConfigureAwait(false);
                return socket;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        IPAddress[] addresses = await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
        if (addresses.Length == 0)
        {
            throw new SocketException((int)SocketError.HostNotFound);
        }

        SocketException? lastSocketEx = null;
        foreach (IPAddress addr in addresses)
        {
            ct.ThrowIfCancellationRequested();
            var socket = new Socket(addr.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(new IPEndPoint(addr, port), ct).ConfigureAwait(false);
                return socket;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                socket.Dispose();
                throw;
            }
            catch (SocketException ex)
            {
                socket.Dispose();
                lastSocketEx = ex;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        throw lastSocketEx ?? new SocketException((int)SocketError.NetworkUnreachable);
    }

    public static (ProbeErrorKind Kind, string TechnicalMessage, string PlainEnglishCause, string Remediation) ClassifyProbeException(
        Exception ex,
        ProbeProtocol protocol,
        TimeSpan timeout,
        CancellationToken callerCt)
    {
        string protoLabel = protocol == ProbeProtocol.Tls ? "TLS" : "SSH";
        string combinedMsg = UnwrapExceptionMessages(ex);

        if (ex is OperationCanceledException || callerCt.IsCancellationRequested)
        {
            if (callerCt.IsCancellationRequested)
            {
                return (
                    ProbeErrorKind.Cancelled,
                    $"{protoLabel} probe cancelled before completion.",
                    $"The {protoLabel} check was cancelled before completion.",
                    "Re-run the probe when ready.");
            }

            return (
                ProbeErrorKind.Timeout,
                $"{protoLabel} probe timed out after {timeout.TotalSeconds:F1}s.",
                $"The {protoLabel} endpoint did not finish responding within {timeout.TotalSeconds:F1} seconds.",
                "Confirm the host and port are reachable through firewalls/VPNs, or increase '--timeout'.");
        }

        SocketException? sockEx = FindException<SocketException>(ex);
        if (sockEx != null)
        {
            switch (sockEx.SocketErrorCode)
            {
                case SocketError.HostNotFound:
                case SocketError.TryAgain:
                case SocketError.NoData:
                    return (
                        ProbeErrorKind.DnsResolutionFailed,
                        combinedMsg,
                        "The target hostname could not be resolved via DNS.",
                        "Verify the hostname spelling and DNS configuration, or probe an IP address directly (with '@sni-host' for TLS).");

                case SocketError.ConnectionRefused:
                    return (
                        ProbeErrorKind.ConnectionRefused,
                        combinedMsg,
                        $"The host actively refused the TCP connection on the {protoLabel} port.",
                        $"Check that the {protoLabel} service is running, listening on this port, and permitted by firewall rules.");

                case SocketError.TimedOut:
                    return (
                        ProbeErrorKind.Timeout,
                        combinedMsg,
                        $"The TCP connection to the {protoLabel} endpoint timed out.",
                        "Check firewall rules, security groups, or routing, or increase '--timeout'.");

                case SocketError.NetworkUnreachable:
                case SocketError.HostUnreachable:
                case SocketError.AddressNotAvailable:
                case SocketError.AddressFamilyNotSupported:
                    return (
                        ProbeErrorKind.NetworkUnreachable,
                        combinedMsg,
                        "No network route reached the target host or IP address family.",
                        "Verify VPN/routing connectivity and IPv4/IPv6 network reachability.");

                case SocketError.ConnectionReset:
                case SocketError.Shutdown:
                case SocketError.ConnectionAborted:
                    if (protocol == ProbeProtocol.Ssh)
                    {
                        return (
                            ProbeErrorKind.SshConnectionDropped,
                            combinedMsg,
                            "The SSH server closed the connection before completing algorithm negotiation.",
                            "Check SSH IP allowlists, fail2ban, or MaxStartups rate limits, and verify an SSH-2.0 server is listening.");
                    }
                    return (
                        ProbeErrorKind.TlsHandshakeFailed,
                        combinedMsg,
                        "The peer reset or closed the connection during the TLS handshake (often due to SNI mismatch, mTLS requirement, or protocol filtering).",
                        "Try specifying the expected SNI hostname via '@sni-host' or '--sni <host>', and verify TLS 1.2/1.3 is enabled.");
            }
        }

        AuthenticationException? authEx = FindException<AuthenticationException>(ex);
        if (authEx != null)
        {
            if (combinedMsg.Contains("client certificate", StringComparison.OrdinalIgnoreCase) ||
                combinedMsg.Contains("certificate_required", StringComparison.OrdinalIgnoreCase) ||
                combinedMsg.Contains("bad_certificate", StringComparison.OrdinalIgnoreCase))
            {
                return (
                    ProbeErrorKind.MutualTlsRequired,
                    combinedMsg,
                    "The server rejected the unauthenticated TLS probe because it requires a client certificate (mutual TLS).",
                    "This is expected for mTLS-enforced endpoints; verify server TLS settings directly via config scan.");
            }

            if (combinedMsg.Contains("unrecognized_name", StringComparison.OrdinalIgnoreCase))
            {
                return (
                    ProbeErrorKind.SniOrHostMismatch,
                    combinedMsg,
                    "The server rejected the TLS Server Name Indication (SNI) hostname.",
                    "Pass the virtual host domain via '--tls <ip_or_host>@<sni-domain>' or '--sni <sni-domain>'.");
            }

            return (
                ProbeErrorKind.TlsHandshakeFailed,
                combinedMsg,
                "The TLS handshake failed (for example, incompatible TLS version, cipher mismatch, or SNI requirement).",
                "Verify the port serves TLS (not plain HTTP), check SNI ('--sni'), and confirm TLS 1.2/1.3 support.");
        }

        if (ex is EndOfStreamException)
        {
            if (protocol == ProbeProtocol.Ssh)
            {
                return (
                    ProbeErrorKind.SshConnectionDropped,
                    combinedMsg,
                    "The SSH server closed the connection before sending its SSH-2.0 banner or KEXINIT packet.",
                    "Check SSH allowlists, fail2ban, or MaxStartups limits, and confirm the target port runs SSH.");
            }

            return (
                ProbeErrorKind.TlsHandshakeFailed,
                combinedMsg,
                "The peer closed the TLS connection unexpectedly during handshake.",
                "Verify the port serves TLS and check whether SNI ('--sni') or client certificates (mTLS) are required.");
        }

        if (ex is InvalidDataException)
        {
            if (protocol == ProbeProtocol.Ssh && combinedMsg.Contains("SSH-1.", StringComparison.Ordinal))
            {
                return (
                    ProbeErrorKind.SshProtocolUnsupported,
                    combinedMsg,
                    "The target server advertised legacy SSH-1.x, which lacks modern binary KEXINIT negotiation and is cryptographically broken.",
                    "Upgrade or replace the SSH daemon with OpenSSH 9.9+ configured for SSH-2.0 and hybrid PQC key exchange.");
            }

            if (protocol == ProbeProtocol.Ssh &&
                (combinedMsg.Contains("banner", StringComparison.OrdinalIgnoreCase) ||
                 combinedMsg.Contains("identification", StringComparison.OrdinalIgnoreCase)))
            {
                return (
                    ProbeErrorKind.SshBannerFailed,
                    combinedMsg,
                    "The endpoint did not send a valid RFC 4253 SSH identification banner.",
                    "Verify the target port is an SSH server and not another protocol (for example, HTTP/TLS).");
            }

            return (
                ProbeErrorKind.ProtocolError,
                combinedMsg,
                $"The {protoLabel} endpoint returned unexpected or malformed handshake data.",
                $"Confirm the port runs {protoLabel} and is reachable without protocol-interfering proxies.");
        }

        return (
            ProbeErrorKind.Unknown,
            combinedMsg,
            $"The {protoLabel} probe failed: {combinedMsg}",
            "Verify host reachability, port number, and service health, then retry.");
    }

    private static T? FindException<T>(Exception ex) where T : Exception
    {
        Exception? cur = ex;
        for (int depth = 0; cur != null && depth < 8; depth++)
        {
            if (cur is T match)
            {
                return match;
            }
            cur = cur.InnerException;
        }
        return null;
    }

    private static string UnwrapExceptionMessages(Exception ex)
    {
        var sb = new StringBuilder();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        Exception? cur = ex;
        for (int depth = 0; cur != null && depth < 6; depth++)
        {
            string part = ShieldDeclarations.SanitizeUntrustedSingleLine(cur.Message, 180);
            if (!string.IsNullOrEmpty(part) && seen.Add(part))
            {
                if (sb.Length > 0)
                {
                    sb.Append(" -> ");
                }
                sb.Append(part);
            }
            cur = cur.InnerException;
        }

        return ShieldDeclarations.SanitizeUntrustedSingleLine(sb.ToString(), 256);
    }
}
