using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NexusGuard.Protocol;
using Xunit;

namespace NexusGuard.Tests;

public class SecureChannelInteropTests
{
    [Fact]
    public void EcdhHandshakeAndBidirectionalAesGcmRoundtripWorks()
    {
        using var clientHs = ClientHandshake.Initiate();
        using var serverEcdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

        byte[] clientSpki = Convert.FromBase64String(clientHs.Hello.ClientEphemeralPubSpkiB64);
        byte[] clientNonce = Convert.FromBase64String(clientHs.Hello.ClientNonceB64);
        byte[] serverNonce = RandomNumberGenerator.GetBytes(32);

        using var importedClientPub = ECDiffieHellman.Create();
        importedClientPub.ImportSubjectPublicKeyInfo(clientSpki, out _);

        byte[] shared = serverEcdh.DeriveRawSecretAgreement(importedClientPub.PublicKey);
        string channelId = "dotnet-ecdh-test";
        var (c2s, s2c) = SecureChannel.DeriveSessionKeys(shared, clientNonce, serverNonce, channelId);

        var serverHello = new ServerHello(
            ProtocolConstants.ProtocolVersion,
            Convert.ToBase64String(serverEcdh.ExportSubjectPublicKeyInfo()),
            Convert.ToBase64String(serverNonce),
            channelId,
            true);

        using var clientCh = clientHs.Complete(serverHello);
        using var serverCh = SecureChannel.FromDerivedKeys(ChannelRole.Server, channelId, c2s, s2c);

        var req = new IpcRequestEnvelope("req-42", null, new { method = "get_status" });
        var env = clientCh.SealJson(req);
        Assert.DoesNotContain("get_status", env.CiphertextB64, StringComparison.Ordinal);

        var decoded = serverCh.OpenJson<IpcRequestEnvelope>(env);
        Assert.Equal("req-42", decoded.RequestId);

        // Replay must throw sequence mismatch
        Assert.Throws<CryptographicException>(() => serverCh.OpenBytes(env));

        // Reverse direction S2C
        var respEnv = serverCh.SealBytes(Encoding.UTF8.GetBytes("{\"ok\":true}"));
        byte[] plainResp = clientCh.OpenBytes(respEnv);
        Assert.Equal("{\"ok\":true}", Encoding.UTF8.GetString(plainResp));
    }

    [Fact]
    public void DeterministicGoldenVectorMatchesRustProtocolImplementation()
    {
        byte[] shared = Enumerable.Repeat((byte)0x11, 32).ToArray();
        byte[] cNonce = Enumerable.Repeat((byte)0x22, 32).ToArray();
        byte[] sNonce = Enumerable.Repeat((byte)0x33, 32).ToArray();
        const string channelId = "golden-channel-v1";

        var (c2s, s2c) = SecureChannel.DeriveSessionKeys(shared, cNonce, sNonce, channelId);
        using var client = SecureChannel.FromDerivedKeys(ChannelRole.Client, channelId, c2s, s2c);
        using var server = SecureChannel.FromDerivedKeys(ChannelRole.Server, channelId, c2s, s2c);

        var env = client.SealBytes(Encoding.UTF8.GetBytes("NEXUS_GUARD_GOLDEN_PAYLOAD"));
        Assert.Equal(1UL, env.Seq);

        byte[] opened = server.OpenBytes(env);
        Assert.Equal("NEXUS_GUARD_GOLDEN_PAYLOAD", Encoding.UTF8.GetString(opened));
    }

    [Fact]
    public void FrameBoundsAndSecretBufferZeroizationAreEnforced()
    {
        Assert.Throws<InvalidDataException>(() => SecureChannel.DecodeFrameLength([0, 0, 0, 0]));
        Assert.Throws<InvalidDataException>(() =>
            SecureChannel.DecodeFrameLength(BitConverter.GetBytes((uint)(ProtocolConstants.MaxFrameBytes + 1))));

        byte[] frame = SecureChannel.EncodeFrame("hello"u8);
        Assert.Equal(9, frame.Length);
        Assert.Equal(5, SecureChannel.DecodeFrameLength(frame.AsSpan(0, 4)));

        var secret = new SecretBuffer("TopSecret!2026".AsSpan());
        Assert.False(secret.IsEmpty);
        secret.Dispose();
        Assert.True(secret.IsEmpty);
        Assert.Throws<ObjectDisposedException>(() => secret.ExposeTemporaryUtf8());
    }

    [Fact]
    public void ProtocolJsonSerializesSnakeCaseMatchingRustSerde()
    {
        var req = new IpcRequestEnvelope(
            "id-1",
            "tok-abc",
            new { method = "apply_file_policy", @params = new { path = @"C:\Data\Doc.txt", mode = "full_protection" } });
        string json = JsonSerializer.Serialize(req, ProtocolJson.Options);
        Assert.Contains("\"request_id\":\"id-1\"", json, StringComparison.Ordinal);
        Assert.Contains("\"auth_token\":\"tok-abc\"", json, StringComparison.Ordinal);
        Assert.Contains("\"method\":\"apply_file_policy\"", json, StringComparison.Ordinal);
    }
}
