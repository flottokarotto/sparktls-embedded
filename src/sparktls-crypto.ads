--  SPARKTLS.Crypto - ZFP-safe cryptographic facade over SPARKNaCl & SPARKTLSCrypto

with SPARKNaCl;
with SPARKNaCl.Hashing.SHA512;
with SPARKTLSCrypto.Hashing.SHA256;
with SPARKTLS.Profile;

package SPARKTLS.Crypto with
   SPARK_Mode => On
is
   subtype SHA256_Context is SPARKTLSCrypto.Hashing.SHA256.Context;
   subtype SHA512_Context is SPARKNaCl.Hashing.SHA512.Context;

   ----------------------------------------------------------------------------
   --  Constant-time comparison & memory sanitization
   ----------------------------------------------------------------------------

   function CT_Equal (A, B : Byte_Seq) return Boolean
   with Global => null,
        Pre    => (if A'Length > 0 then A'Last < N32'Last)
                  and then (if B'Length > 0 then B'Last < N32'Last);

   procedure Sanitize (Buf : out Byte_Seq)
   with Global => null;

   ----------------------------------------------------------------------------
   --  SHA-256 (one-shot and streaming)
   ----------------------------------------------------------------------------

   procedure SHA256_Init (Ctx : out SHA256_Context)
   with Global => null;

   procedure SHA256_Update (Ctx : in out SHA256_Context; Data : Byte_Seq)
   with Global => null,
        Pre    => Data'Last < N32'Last - 128;

   procedure SHA256_Final (Ctx : in out SHA256_Context; Digest : out Bytes_32)
   with Global => null;

   procedure SHA256_Hash (Data : Byte_Seq; Digest : out Bytes_32)
   with Global => null,
        Pre    => Data'Last < N32'Last - 128;

   ----------------------------------------------------------------------------
   --  SHA-512 (one-shot and streaming)
   ----------------------------------------------------------------------------

   procedure SHA512_Init (Ctx : out SHA512_Context)
   with Global => null;

   procedure SHA512_Update (Ctx : in out SHA512_Context; Data : Byte_Seq)
   with Global => null,
        Pre    => Data'Last < N32'Last - 128;

   procedure SHA512_Final (Ctx : in out SHA512_Context; Digest : out Bytes_64)
   with Global => null;

   procedure SHA512_Hash (Data : Byte_Seq; Digest : out Bytes_64)
   with Global => null,
        Pre    => Data'Last < N32'Last - 128;

   ----------------------------------------------------------------------------
   --  HMAC-SHA256 & HKDF-SHA256
   ----------------------------------------------------------------------------

   procedure HMAC_SHA256
     (Key    : Byte_Seq;
      Msg    : Byte_Seq;
      Digest : out Bytes_32)
   with Global => null,
        Pre    => Msg'First = 0
                  and then Msg'Last < N32'Last - 256
                  and then (if Key'Length > 0 then Key'First = 0)
                  and then Key'Last < N32'Last - 256;

   procedure HKDF_Extract
     (Salt : Byte_Seq;
      IKM  : Byte_Seq;
      PRK  : out Bytes_32)
   with Global => null,
        Pre    => IKM'First = 0
                  and then IKM'Length > 0
                  and then IKM'Last < N32'Last - 256
                  and then (if Salt'Length > 0 then Salt'First = 0)
                  and then Salt'Last < N32'Last - 256;

   procedure HKDF_Expand
     (PRK  : Bytes_32;
      Info : Byte_Seq;
      OKM  : out Byte_Seq)
   with Global => null,
        Pre    => OKM'First = 0
                  and then OKM'Length > 0
                  and then OKM'Length <= 32 * 255
                  and then (if Info'Length > 0 then Info'First = 0)
                  and then Info'Last < N32'Last - 512;

   ----------------------------------------------------------------------------
   --  X25519 (RFC 7748, table-free via SPARKNaCl.Scalar)
   ----------------------------------------------------------------------------

   procedure X25519_Keypair (Seed : Bytes_32; Pub : out Bytes_32)
   with Global => null;

   --  Computes X25519(SK, Peer_PK) and rejects all-zero shared secrets (RFC 7748 §6.1).
   procedure X25519_Shared
     (SK      : Bytes_32;
      Peer_PK : Bytes_32;
      Shared  : out Bytes_32;
      OK      : out Boolean)
   with Global => null;

   ----------------------------------------------------------------------------
   --  Ed25519 (RFC 8032, constant-time via SPARKNaCl.Sign)
   ----------------------------------------------------------------------------

   Max_Sign_Bytes : constant N32 := Profile.Max_Cert_DER;

   procedure Ed25519_Public_From_Seed (Seed : Bytes_32; PK : out Bytes_32)
   with Global => null;

   procedure Ed25519_Sign
     (Seed : Bytes_32;
      Msg  : Byte_Seq;
      Sig  : out Bytes_64)
   with Global => null,
        Pre    => Msg'First = 0
                  and then Msg'Last < N32'Last
                  and then Msg'Length <= Max_Sign_Bytes;

   function Ed25519_Verify
     (PK  : Bytes_32;
      Msg : Byte_Seq;
      Sig : Bytes_64) return Boolean
   with Global => null,
        Pre    => Msg'Last < N32'Last - 128;

   ----------------------------------------------------------------------------
   --  Streaming Ed25519 Verification (O(1) RAM, RFC 8032)
   --  Intended for firmware/bootloader verification without full-image buffering.
   ----------------------------------------------------------------------------

   type Ed25519_Verify_Context is private;

   function Ed25519_Verify_Is_Active
     (Ctx : Ed25519_Verify_Context) return Boolean
   with Global => null;

   procedure Ed25519_Verify_Init
     (Ctx : out Ed25519_Verify_Context;
      PK  : Bytes_32;
      Sig : Bytes_64)
   with Global => null,
        Post   => Ed25519_Verify_Is_Active (Ctx);

   procedure Ed25519_Verify_Update
     (Ctx  : in out Ed25519_Verify_Context;
      Data : Byte_Seq)
   with Global => null,
        Pre    => Ed25519_Verify_Is_Active (Ctx)
                  and then Data'Last < N32'Last - 128,
        Post   => Ed25519_Verify_Is_Active (Ctx);

   procedure Ed25519_Verify_Final
     (Ctx   : in out Ed25519_Verify_Context;
      Valid : out Boolean)
   with Global => null,
        Post   => not Ed25519_Verify_Is_Active (Ctx)
                  and (if not Ed25519_Verify_Is_Active (Ctx)'Old
                       then not Valid);

   procedure Ed25519_Verify_Wipe (Ctx : out Ed25519_Verify_Context)
   with Global => null,
        Post   => not Ed25519_Verify_Is_Active (Ctx);

private
   type Ed25519_Verify_Context is record
      Hash_Ctx : SHA512_Context;
      PK       : Bytes_32 := (others => 0);
      Sig      : Bytes_64 := (others => 0);
      Active   : Boolean  := False;
   end record;

   function Ed25519_Verify_Is_Active
     (Ctx : Ed25519_Verify_Context) return Boolean
   is (Ctx.Active);

end SPARKTLS.Crypto;
