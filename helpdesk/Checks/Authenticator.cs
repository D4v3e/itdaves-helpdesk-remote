using System.Buffers.Binary;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

internal sealed class Authenticator : IDisposable
{
    static string B64(byte[] bytes)=>WebEncoders.Base64UrlEncode(bytes);
    readonly byte[] id=RandomNumberGenerator.GetBytes(32);
    readonly ECDsa key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
    string? handle;
    uint counter;
    static byte[] Client(string type,JsonElement options,string origin)=>JsonSerializer.SerializeToUtf8Bytes(new{
        type,challenge=options.GetProperty("challenge").GetString(),origin,crossOrigin=false
    });
    byte[] Data(byte flags)
    {
        var bytes=new byte[37];
        SHA256.HashData("localhost"u8).CopyTo(bytes,0);
        bytes[32]=flags;
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(33),++counter);
        return bytes;
    }
    public Proof Register(JsonElement options,string origin)
    {
        handle=options.GetProperty("user").GetProperty("id").GetString();
        var pt=key.ExportParameters(false).Q;
        var map=new CborWriter();
        map.WriteStartMap(5);
        map.WriteInt32(1);map.WriteInt32(2);
        map.WriteInt32(3);map.WriteInt32(-7);
        map.WriteInt32(-1);map.WriteInt32(1);
        map.WriteInt32(-2);map.WriteByteString(pt.X!);
        map.WriteInt32(-3);map.WriteByteString(pt.Y!);
        map.WriteEndMap();
        byte[] data=[..Data(69),..new byte[16],0,32,..id,..map.Encode()];
        var obj=new CborWriter();
        obj.WriteStartMap(3);
        obj.WriteTextString("fmt");obj.WriteTextString("none");
        obj.WriteTextString("attStmt");obj.WriteStartMap(0);obj.WriteEndMap();
        obj.WriteTextString("authData");obj.WriteByteString(data);obj.WriteEndMap();
        return Format(new{attestationObject=B64(obj.Encode()),clientDataJSON=B64(Client("webauthn.create",options,origin)),transports=new[]{"internal"}});
    }
    public Proof Assert(JsonElement options,string origin,bool verified=true)
    {
        var client=Client("webauthn.get",options,origin);
        var data=Data(verified?(byte)5:(byte)1);
        byte[] input=[..data,..SHA256.HashData(client)];
        var signature=key.SignData(input,HashAlgorithmName.SHA256,DSASignatureFormat.Rfc3279DerSequence);
        return Format(new{authenticatorData=B64(data),clientDataJSON=B64(client),signature=B64(signature),userHandle=handle});
    }
    Proof Format(object response)=>new(JsonSerializer.Serialize(new{id=B64(id),rawId=B64(id),type="public-key",response,clientExtensionResults=new{}}));
    public void Dispose()=>key.Dispose();
}
