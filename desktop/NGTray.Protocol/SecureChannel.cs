using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace NexusGuard.Protocol;

public enum ChannelRole
{
    Client,
    Server
}

/// <summary>
/// Ephemeral ECDH NIST P-256 + HKDF-SHA256 + AES-256-GCM authenticated encrypted channel
/// byte-for-byte compatible with Rust `ng-protocol::crypto`.
/// </summary>
public sealed class SecureChannel : IDisposable
{
    public const byte DirectionC2S = 0x01;
    public const byte DirectionS2C = 0x02;
    private const int TagSizeBytes = 16;

    private readonly ChannelRole _role;
    private readonly string _channelId;
    private readonly byte[] _c2sKey;
    private readonly byte[] _s2cKey;
    private ulong _sendSeq;
    private ulong _recvSeq;
    private bool _disposed;

    private SecureChannel(ChannelRole role, string channelId, byte[] c2sKey, byte[] s2cKey)
    {
        _role = role;
        _channelId = channelId;
        _c2sKey = c2sKey;
        _s2cKey = s2cKey;
    }

    public string ChannelId => _channelId;

    public static SecureChannel FromDerivedKeys(
        ChannelRole role,
        string channelId,
        ReadOnlySpan<byte> c2sKey,
        ReadOnlySpan<byte> s2cKey)
    {
        if (c2sKey.Length != 32 || s2cKey.Length != 32)
        {
            throw new ArgumentException("Session keys must be exactly 32 bytes.");
        }

        return new SecureChannel(role, channelId, c2sKey.ToArray(), s2cKey.ToArray());
    }

    public static (byte[] C2SKey, byte[] S2CKey) DeriveSessionKeys(
        ReadOnlySpan<byte> sharedSecret,
        ReadOnlySpan<byte> clientNonce,
        ReadOnlySpan<byte> serverNonce,
        string channelId)
    {
        if (clientNonce.Length != 32 || serverNonce.Length != 32)
        {
            throw new ArgumentException("Nonces must be 32 bytes each.");
        }

        byte[] salt = new byte[64];
        clientNonce.CopyTo(salt.AsSpan(0, 32));
        serverNonce.CopyTo(salt.AsSpan(32, 32));

        byte[] info = Encoding.UTF8.GetBytes($"NEXUS-GUARD-IPC-V1:{channelId}");
        byte[] okm = new byte[64];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, sharedSecret, okm, salt, info);
            return (okm[..32], okm[32..]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(okm);
        }
    }

    public static byte[] BuildNonce(byte direction, ulong seq)
    {
        byte[] nonce = new byte[12];
        nonce[0] = direction;
        BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4, 8), seq);
        return nonce;
    }

    public static byte[] BuildAad(byte direction, ulong seq, string channelId)
    {
        byte[] cidBytes = Encoding.UTF8.GetBytes(channelId);
        byte[] aad = new byte[4 + 1 + 8 + cidBytes.Length];
        Encoding.ASCII.GetBytes("NG1|", aad.AsSpan(0, 4));
        aad[4] = direction;
        BinaryPrimitives.WriteUInt64BigEndian(aad.AsSpan(5, 8), seq);
        cidBytes.CopyTo(aad.AsSpan(13));
        return aad;
    }

    public EncryptedEnvelope SealBytes(ReadOnlySpan<byte> plaintext)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _sendSeq = checked(_sendSeq + 1);
        byte dir = _role == ChannelRole.Client ? DirectionC2S : DirectionS2C;
        byte[] key = _role == ChannelRole.Client ? _c2sKey : _s2cKey;

        byte[] nonce = BuildNonce(dir, _sendSeq);
        byte[] aad = BuildAad(dir, _sendSeq, _channelId);
        byte[] combined = new byte[plaintext.Length + TagSizeBytes];

        using var aes = new AesGcm(key, TagSizeBytes);
        aes.Encrypt(
            nonce,
            plaintext,
            combined.AsSpan(0, plaintext.Length),
            combined.AsSpan(plaintext.Length, TagSizeBytes),
            aad);

        return new EncryptedEnvelope(_sendSeq, Convert.ToBase64String(combined));
    }

    public byte[] OpenBytes(EncryptedEnvelope envelope)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ulong expected = checked(_recvSeq + 1);
        if (envelope.Seq != expected)
        {
            throw new CryptographicException(
                $"IPC sequence mismatch: expected {expected}, received {envelope.Seq}.");
        }

        byte dir = _role == ChannelRole.Client ? DirectionS2C : DirectionC2S;
        byte[] key = _role == ChannelRole.Client ? _s2cKey : _c2sKey;
        byte[] combined = Convert.FromBase64String(envelope.CiphertextB64);
        if (combined.Length < TagSizeBytes)
        {
            throw new CryptographicException("Truncated AEAD ciphertext.");
        }

        int cipherLen = combined.Length - TagSizeBytes;
        byte[] plaintext = new byte[cipherLen];
        byte[] nonce = BuildNonce(dir, envelope.Seq);
        byte[] aad = BuildAad(dir, envelope.Seq, _channelId);

        using var aes = new AesGcm(key, TagSizeBytes);
        aes.Decrypt(
            nonce,
            combined.AsSpan(0, cipherLen),
            combined.AsSpan(cipherLen, TagSizeBytes),
            plaintext,
            aad);

        _recvSeq = expected;
        return plaintext;
    }

    public EncryptedEnvelope SealJson<T>(T value)
    {
        byte[] jsonBytes = JsonSerializer.SerializeToUtf8Bytes(value, ProtocolJson.Options);
        try
        {
            return SealBytes(jsonBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jsonBytes);
        }
    }

    public T OpenJson<T>(EncryptedEnvelope envelope)
    {
        byte[] jsonBytes = OpenBytes(envelope);
        try
        {
            return JsonSerializer.Deserialize<T>(jsonBytes, ProtocolJson.Options)
                ?? throw new InvalidDataException($"Deserialized null payload for {typeof(T).Name}.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jsonBytes);
        }
    }

    public static byte[] EncodeFrame(ReadOnlySpan<byte> payload)
    {
        if (payload.Length == 0 || payload.Length > ProtocolConstants.MaxFrameBytes)
        {
            throw new InvalidDataException($"Frame length {payload.Length} out of bounds.");
        }

        byte[] frame = new byte[4 + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(0, 4), (uint)payload.Length);
        payload.CopyTo(frame.AsSpan(4));
        return frame;
    }

    public static int DecodeFrameLength(ReadOnlySpan<byte> header4)
    {
        if (header4.Length != 4)
        {
            throw new ArgumentException("Frame header must be 4 bytes.");
        }

        uint len = BinaryPrimitives.ReadUInt32LittleEndian(header4);
        if (len == 0 || len > ProtocolConstants.MaxFrameBytes)
        {
            throw new InvalidDataException($"Frame length {len} exceeds maximum limit.");
        }

        return (int)len;
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            CryptographicOperations.ZeroMemory(_c2sKey);
            CryptographicOperations.ZeroMemory(_s2cKey);
            _disposed = true;
        }
    }
}

public sealed class ClientHandshake : IDisposable
{
    private readonly ECDiffieHellman _ecdh;
    private readonly byte[] _clientNonce;
    private bool _disposed;

    public ClientHello Hello { get; }

    private ClientHandshake(ECDiffieHellman ecdh, byte[] clientNonce, ClientHello hello)
    {
        _ecdh = ecdh;
        _clientNonce = clientNonce;
        Hello = hello;
    }

    public static ClientHandshake Initiate()
    {
        var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] pubSpki = ecdh.ExportSubjectPublicKeyInfo();
        byte[] nonce = RandomNumberGenerator.GetBytes(32);

        var hello = new ClientHello(
            ProtocolConstants.ProtocolVersion,
            Convert.ToBase64String(pubSpki),
            Convert.ToBase64String(nonce));

        return new ClientHandshake(ecdh, nonce, hello);
    }

    public SecureChannel Complete(ServerHello serverHello)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (serverHello.ProtocolVersion != ProtocolConstants.ProtocolVersion)
        {
            throw new CryptographicException($"Unsupported IPC protocol version {serverHello.ProtocolVersion}.");
        }

        byte[] serverSpki = Convert.FromBase64String(serverHello.ServerEphemeralPubSpkiB64);
        byte[] serverNonce = Convert.FromBase64String(serverHello.ServerNonceB64);

        using var serverPub = ECDiffieHellman.Create();
        serverPub.ImportSubjectPublicKeyInfo(serverSpki, out _);

        byte[] sharedSecret = _ecdh.DeriveRawSecretAgreement(serverPub.PublicKey);
        try
        {
            var (c2s, s2c) = SecureChannel.DeriveSessionKeys(
                sharedSecret,
                _clientNonce,
                serverNonce,
                serverHello.ChannelId);
            return SecureChannel.FromDerivedKeys(ChannelRole.Client, serverHello.ChannelId, c2s, s2c);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
        }
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            _ecdh.Dispose();
            CryptographicOperations.ZeroMemory(_clientNonce);
            _disposed = true;
        }
    }
}
