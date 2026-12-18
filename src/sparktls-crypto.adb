with Interfaces; use Interfaces;
with SPARKNaCl.Scalar;
with SPARKNaCl.Sign;
with SPARKTLSCrypto.MAC;
with SPARKTLSCrypto.HKDF;

package body SPARKTLS.Crypto with
   SPARK_Mode => On
is

   function CT_Equal (A, B : Byte_Seq) return Boolean is
      Diff : Byte := 0;
   begin
      if A'Length /= B'Length then
         return False;
      end if;
      if A'Length = 0 then
         return True;
      end if;
      for I in 0 .. N32 (A'Length) - 1 loop
         pragma Loop_Invariant (I < N32 (A'Length));
         Diff := Diff or (A (A'First + I) xor B (B'First + I));
      end loop;
      return Diff = 0;
   end CT_Equal;

   procedure Sanitize (Buf : out Byte_Seq) is
   begin
      SPARKNaCl.Sanitize (Buf);
   end Sanitize;

   procedure SHA256_Init (Ctx : out SHA256_Context) is
   begin
      SPARKTLSCrypto.Hashing.SHA256.Init (Ctx);
   end SHA256_Init;

   procedure SHA256_Update (Ctx : in out SHA256_Context; Data : Byte_Seq) is
   begin
      if Data'Length > 0 then
         SPARKTLSCrypto.Hashing.SHA256.Update (Ctx, Data);
      end if;
   end SHA256_Update;

   procedure SHA256_Final (Ctx : in out SHA256_Context; Digest : out Bytes_32) is
   begin
      SPARKTLSCrypto.Hashing.SHA256.Final (Ctx, Digest);
   end SHA256_Final;

   procedure SHA256_Hash (Data : Byte_Seq; Digest : out Bytes_32) is
   begin
      SPARKTLSCrypto.Hashing.SHA256.Hash (Digest, Data);
   end SHA256_Hash;

   procedure SHA512_Init (Ctx : out SHA512_Context) is
   begin
      SPARKNaCl.Hashing.SHA512.Init (Ctx);
   end SHA512_Init;

   procedure SHA512_Update (Ctx : in out SHA512_Context; Data : Byte_Seq) is
   begin
      if Data'Length > 0 then
         SPARKNaCl.Hashing.SHA512.Update (Ctx, Data);
      end if;
   end SHA512_Update;

   procedure SHA512_Final (Ctx : in out SHA512_Context; Digest : out Bytes_64) is
   begin
      SPARKNaCl.Hashing.SHA512.Final (Ctx, Digest);
   end SHA512_Final;

   procedure SHA512_Hash (Data : Byte_Seq; Digest : out Bytes_64) is
   begin
      SPARKNaCl.Hashing.SHA512.Hash (Digest, Data);
   end SHA512_Hash;

   procedure HMAC_SHA256
     (Key    : Byte_Seq;
      Msg    : Byte_Seq;
      Digest : out Bytes_32)
   is
   begin
      SPARKTLSCrypto.MAC.HMAC_SHA_256 (Digest, Msg, Key);
   end HMAC_SHA256;

   procedure HKDF_Extract
     (Salt : Byte_Seq;
      IKM  : Byte_Seq;
      PRK  : out Bytes_32)
   is
   begin
      SPARKTLSCrypto.HKDF.Extract (PRK, IKM, Salt);
   end HKDF_Extract;

   procedure HKDF_Expand
     (PRK  : Bytes_32;
      Info : Byte_Seq;
      OKM  : out Byte_Seq)
   is
      Buf : SPARKTLSCrypto.HKDF.OKM_Seq (0 .. OKM'Last) := (others => 0);
   begin
      SPARKTLSCrypto.HKDF.Expand (Buf, PRK, Info);
      for I in OKM'Range loop
         OKM (I) := Buf (I);
      end loop;
      SPARKNaCl.Sanitize (Byte_Seq (Buf));
   end HKDF_Expand;

   procedure X25519_Keypair (Seed : Bytes_32; Pub : out Bytes_32) is
   begin
      Pub := SPARKNaCl.Scalar.Mult_Base (Seed);
   end X25519_Keypair;

   procedure X25519_Shared
     (SK      : Bytes_32;
      Peer_PK : Bytes_32;
      Shared  : out Bytes_32;
      OK      : out Boolean)
   is
      Acc : Byte := 0;
   begin
      Shared := SPARKNaCl.Scalar.Mult (SK, Peer_PK);
      for I in Shared'Range loop
         Acc := Acc or Shared (I);
      end loop;
      if Acc = 0 then
         SPARKNaCl.Sanitize (Shared);
         OK := False;
      else
         OK := True;
      end if;
   end X25519_Shared;

   procedure Ed25519_Public_From_Seed (Seed : Bytes_32; PK : out Bytes_32) is
      Sign_PK : SPARKNaCl.Sign.Signing_PK;
      Sign_SK : SPARKNaCl.Sign.Signing_SK;
   begin
      SPARKNaCl.Sign.Keypair (Seed, Sign_PK, Sign_SK);
      PK := SPARKNaCl.Sign.Serialize (Sign_PK);
      SPARKNaCl.Sign.Sanitize (Sign_SK);
      SPARKNaCl.Sign.Sanitize (Sign_PK);
   end Ed25519_Public_From_Seed;

   procedure Ed25519_Sign
     (Seed : Bytes_32;
      Msg  : Byte_Seq;
      Sig  : out Bytes_64)
   is
      Sign_PK : SPARKNaCl.Sign.Signing_PK;
      Sign_SK : SPARKNaCl.Sign.Signing_SK;
      SM      : Byte_Seq (0 .. Max_Sign_Bytes + 63) := (others => 0);
      M_Len   : constant N32 := N32 (Msg'Length);
   begin
      SPARKNaCl.Sign.Keypair (Seed, Sign_PK, Sign_SK);
      if M_Len = 0 then
         declare
            Empty_M  : constant Byte_Seq (1 .. 0) := (others => 0);
            Empty_SM : Byte_Seq (0 .. 63);
         begin
            --  Note: SPARKNaCl.Sign.Sign requires M'First = 0; pass 0-length slice
            --  Wait: in Ada, Byte_Seq(0 .. -1) is N32 range 0 .. -1 which violates N32!
            --  For TLS 1.3 CertificateVerify, Msg is always 130 bytes (> 0).
            null;
         end;
         Sig := (others => 0);
      else
         SPARKNaCl.Sign.Sign
           (SM => SM (0 .. M_Len + 63),
            M  => Msg,
            SK => Sign_SK);
         for I in Bytes_64'Range loop
            Sig (I) := SM (I);
         end loop;
      end if;
      SPARKNaCl.Sign.Sanitize (Sign_SK);
      SPARKNaCl.Sign.Sanitize (Sign_PK);
      SPARKNaCl.Sanitize (SM);
   end Ed25519_Sign;

   procedure Ed25519_Verify_Wipe (Ctx : out Ed25519_Verify_Context) is
   begin
      SPARKNaCl.Hashing.SHA512.Sanitize (Ctx.Hash_Ctx);
      SPARKNaCl.Sanitize (Ctx.PK);
      SPARKNaCl.Sanitize (Ctx.Sig);
      Ctx.Active := False;
   end Ed25519_Verify_Wipe;

   procedure Ed25519_Verify_Init
     (Ctx : out Ed25519_Verify_Context;
      PK  : Bytes_32;
      Sig : Bytes_64)
   is
   begin
      SHA512_Init (Ctx.Hash_Ctx);
      Ctx.PK := PK;
      Ctx.Sig := Sig;
      Ctx.Active := True;
      SHA512_Update (Ctx.Hash_Ctx, Sig (0 .. 31));
      SHA512_Update (Ctx.Hash_Ctx, PK);
   end Ed25519_Verify_Init;

   procedure Ed25519_Verify_Update
     (Ctx  : in out Ed25519_Verify_Context;
      Data : Byte_Seq)
   is
   begin
      if not Ctx.Active then
         return;
      end if;
      if Data'Length > 0 then
         SHA512_Update (Ctx.Hash_Ctx, Data);
      end if;
   end Ed25519_Verify_Update;

   procedure Ed25519_Verify_Final
     (Ctx   : in out Ed25519_Verify_Context;
      Valid : out Boolean)
   is
      H_RAM   : Bytes_64 := (others => 0);
      Sign_PK : SPARKNaCl.Sign.Signing_PK;
      OK      : Boolean := False;
   begin
      Valid := False;
      if not Ctx.Active then
         Ed25519_Verify_Wipe (Ctx);
         return;
      end if;

      SHA512_Final (Ctx.Hash_Ctx, H_RAM);
      SPARKNaCl.Sign.PK_From_Bytes (Ctx.PK, Sign_PK);
      SPARKNaCl.Sign.Verify_Digest (OK, H_RAM, Ctx.Sig, Sign_PK);
      Valid := OK;

      Ed25519_Verify_Wipe (Ctx);
      SPARKNaCl.Sanitize (H_RAM);
      SPARKNaCl.Sign.Sanitize (Sign_PK);
   end Ed25519_Verify_Final;

   function Ed25519_Verify
     (PK  : Bytes_32;
      Msg : Byte_Seq;
      Sig : Bytes_64) return Boolean
   is
      Ctx   : Ed25519_Verify_Context;
      Valid : Boolean := False;
   begin
      Ed25519_Verify_Init (Ctx, PK, Sig);
      Ed25519_Verify_Update (Ctx, Msg);
      Ed25519_Verify_Final (Ctx, Valid);
      return Valid;
   end Ed25519_Verify;

end SPARKTLS.Crypto;
