with SPARKNaCl.Hashing.SHA2_Common; use SPARKNaCl.Hashing.SHA2_Common;

package body SPARKNaCl.Hashing.SHA512
  with SPARK_Mode => On
is
   pragma Warnings (GNATProve, Off, "pragma * ignored (not yet supported)");

   --------------------------------------------------------
   --  Local subprogram declarations
   --------------------------------------------------------

   procedure Hash_512 (Output :    out Digest;
                       M      : in     Byte_Seq)
     with Global => null,
          Always_Terminates;

   --------------------------------------------------------
   --  Local subprogram bodies
   --------------------------------------------------------

   procedure Hash_512 (Output :    out Digest;
                       M      : in     Byte_Seq)
   is
      H : Bytes_64;
   begin
      Hash_512_Core (H, IV_512, M);
      Output := H;
   end Hash_512;

   procedure Hash (Output :    out Digest;
                   M      : in     Byte_Seq)
   is
   begin
      Hash_512 (Output, M);
   end Hash;

   function Hash (M : in Byte_Seq) return Digest
   is
      R : Digest;
   begin
      Hash_512 (R, M);
      return R;
   end Hash;

   procedure Init (Ctx : out Context)
   is
   begin
      Ctx.State   := IV_512;
      Ctx.Buffer  := (others => 0);
      Ctx.Buf_Len := 0;
      Ctx.Total   := 0;
   end Init;

   procedure Update (Ctx  : in out Context;
                     Data : in     Byte_Seq)
   is
      Pos       : N32;
      Remaining : N32;
      Space     : N32;
   begin
      if Data'Length = 0 then
         return;
      end if;

      Pos       := Data'First;
      Remaining := N32 (Data'Length);

      if Ctx.Buf_Len > 0 then
         Space := 128 - Ctx.Buf_Len;
         if Remaining < Space then
            Ctx.Buffer (Ctx.Buf_Len .. Ctx.Buf_Len + Remaining - 1) :=
              Data (Pos .. Pos + Remaining - 1);
            Ctx.Buf_Len := Ctx.Buf_Len + Remaining;
            Ctx.Total   := Ctx.Total + U64 (Remaining);
            return;
         end if;
         Ctx.Buffer (Ctx.Buf_Len .. 127) := Data (Pos .. Pos + Space - 1);
         Hashblocks_512 (Ctx.State, Ctx.Buffer);
         Pos         := Pos + Space;
         Remaining   := Remaining - Space;
         Ctx.Buf_Len := 0;
      end if;

      if Remaining >= 128 then
         declare
            Full_Blocks : constant N32 := (Remaining / 128) * 128;
         begin
            Hashblocks_512 (Ctx.State, Data (Pos .. Pos + Full_Blocks - 1));
            Pos       := Pos + Full_Blocks;
            Remaining := Remaining - Full_Blocks;
         end;
      end if;

      if Remaining > 0 then
         Ctx.Buffer (0 .. Remaining - 1) := Data (Pos .. Pos + Remaining - 1);
         Ctx.Buf_Len := Remaining;
      end if;

      Ctx.Total := Ctx.Total + U64 (Data'Length);
   end Update;

   procedure Final (Ctx    : in out Context;
                    Output :    out Digest)
   is
      P : N32;
   begin
      Ctx.Buffer (Ctx.Buf_Len) := 16#80#;
      P := Ctx.Buf_Len + 1;

      if P > 112 then
         for I in P .. 127 loop
            Ctx.Buffer (I) := 0;
         end loop;
         Hashblocks_512 (Ctx.State, Ctx.Buffer);
         P := 0;
      end if;

      for I in P .. 118 loop
         Ctx.Buffer (I) := 0;
      end loop;

      Ctx.Buffer (119) := Byte (Shift_Right (Ctx.Total, 61));
      Ctx.Buffer (120 .. 127) := Big_Endian_Unpack (Shift_Left (Ctx.Total, 3));
      Hashblocks_512 (Ctx.State, Ctx.Buffer);
      Output := Ctx.State;
   end Final;

   procedure Sanitize (Ctx : out Context)
   is
   begin
      SPARKNaCl.Sanitize (Ctx.State);
      SPARKNaCl.Sanitize (Ctx.Buffer);
      Ctx.Buf_Len := 0;
      Ctx.Total   := 0;
   end Sanitize;

end SPARKNaCl.Hashing.SHA512;
