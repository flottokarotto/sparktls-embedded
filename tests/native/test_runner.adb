with Ada.Text_IO; use Ada.Text_IO;
with Ada.Command_Line;
with Interfaces; use Interfaces;
with SPARKTLS; use SPARKTLS;
with SPARKTLS.AEAD;
with SPARKTLS.Client;
with SPARKTLS.Crypto;
with SPARKTLS.KEX;
with SPARKTLS.Key_Schedule;
with SPARKTLS.Profile;
with SPARKTLS.Server;
with SPARKTLS.Session;
with SPARKTLS.Transcript;
with SPARKTLS.Wire;
with SPARKTLS.X509;
with Test_PKI;

procedure Test_Runner is

   Failures : Natural := 0;

   procedure Check (Cond : Boolean; Name : String) is
   begin
      if Cond then
         Put_Line ("  [PASS] " & Name);
      else
         Put_Line ("  [FAIL] " & Name);
         Failures := Failures + 1;
      end if;
   end Check;

   --  Deterministic test PRNG (XorShift32-based, test harness only)
   PRNG_State : Unsigned_32 := 16#CAFE_BABE#;

   procedure Test_Rng (Buf : out Byte_Seq; OK : out Boolean) is
   begin
      for I in Buf'Range loop
         PRNG_State := PRNG_State xor Shift_Left (PRNG_State, 13);
         PRNG_State := PRNG_State xor Shift_Right (PRNG_State, 17);
         PRNG_State := PRNG_State xor Shift_Left (PRNG_State, 5);
         Buf (I) := Byte (PRNG_State and 16#FF#);
      end loop;
      OK := True;
   end Test_Rng;

   procedure Time_Valid_2026
     (Year : out Natural; Month : out Positive; Day : out Positive;
      Hour, Minute, Second : out Natural; OK : out Boolean)
   is
   begin
      Year := 2027; Month := 1; Day := 1;
      Hour := 12; Minute := 0; Second := 0;
      OK := True;
   end Time_Valid_2026;

   procedure Time_Expired_2040
     (Year : out Natural; Month : out Positive; Day : out Positive;
      Hour, Minute, Second : out Natural; OK : out Boolean)
   is
   begin
      Year := 2040; Month := 1; Day := 1;
      Hour := 0; Minute := 0; Second := 0;
      OK := True;
   end Time_Expired_2040;

   Trust_Store : aliased X509.Trust_Store;

   ----------------------------------------------------------------------------
   --  1. Crypto & RFC Vectors
   ----------------------------------------------------------------------------
   procedure Run_Crypto_Tests is
      --  SHA-256("abc")
      ABC : constant Byte_Seq (0 .. 2) := (16#61#, 16#62#, 16#63#);
      Expected_ABC : constant Bytes_32 :=
        (16#BA#, 16#78#, 16#16#, 16#BF#, 16#8F#, 16#01#, 16#CF#, 16#EA#,
         16#41#, 16#41#, 16#40#, 16#DE#, 16#5D#, 16#AE#, 16#22#, 16#23#,
         16#B0#, 16#03#, 16#61#, 16#A3#, 16#96#, 16#17#, 16#7A#, 16#9C#,
         16#B4#, 16#10#, 16#FF#, 16#61#, 16#F2#, 16#00#, 16#15#, 16#AD#);
      D1, D2 : Bytes_32;
      Ctx : Crypto.SHA256_Context;
   begin
      Put_Line ("=== Crypto & KEX Unit Tests ===");
      Crypto.SHA256_Hash (ABC, D1);
      Check (Crypto.CT_Equal (D1, Expected_ABC), "SHA-256('abc') one-shot");

      Crypto.SHA256_Init (Ctx);
      Crypto.SHA256_Update (Ctx, ABC (0 .. 0));
      Crypto.SHA256_Update (Ctx, ABC (1 .. 2));
      Crypto.SHA256_Final (Ctx, D2);
      Check (Crypto.CT_Equal (D2, Expected_ABC), "SHA-256('abc') streaming");

      --  RFC 7748 Section 6.1 X25519 test vector
      declare
         A_SK : constant Bytes_32 :=
           (16#77#, 16#07#, 16#6D#, 16#0A#, 16#73#, 16#18#, 16#A5#, 16#7D#,
            16#3C#, 16#16#, 16#C1#, 16#72#, 16#51#, 16#B2#, 16#66#, 16#45#,
            16#DF#, 16#4C#, 16#2F#, 16#87#, 16#EB#, 16#C0#, 16#99#, 16#2A#,
            16#B1#, 16#77#, 16#FB#, 16#A5#, 16#1D#, 16#B9#, 16#2C#, 16#2A#);
         B_PK : constant Bytes_32 :=
           (16#DE#, 16#9E#, 16#DB#, 16#7D#, 16#7B#, 16#7D#, 16#C1#, 16#B4#,
            16#D3#, 16#5B#, 16#61#, 16#C2#, 16#EC#, 16#E4#, 16#35#, 16#37#,
            16#3F#, 16#83#, 16#43#, 16#C8#, 16#5B#, 16#78#, 16#67#, 16#4D#,
            16#AD#, 16#FC#, 16#7E#, 16#14#, 16#6F#, 16#88#, 16#2B#, 16#4F#);
         Exp_SS : constant Bytes_32 :=
           (16#4A#, 16#5D#, 16#9D#, 16#5B#, 16#A4#, 16#CE#, 16#2D#, 16#E1#,
            16#72#, 16#8E#, 16#3B#, 16#F4#, 16#80#, 16#35#, 16#0F#, 16#25#,
            16#E0#, 16#7E#, 16#21#, 16#C9#, 16#47#, 16#D1#, 16#9E#, 16#33#,
            16#76#, 16#F0#, 16#9B#, 16#3C#, 16#1E#, 16#16#, 16#17#, 16#42#);
         Zero_Point : constant Bytes_32 := (others => 0);
         SS : Bytes_32;
         OK : Boolean;
      begin
         Crypto.X25519_Shared (A_SK, B_PK, SS, OK);
         Check (OK and then Crypto.CT_Equal (SS, Exp_SS), "X25519 RFC 7748 shared secret");
         Crypto.X25519_Shared (A_SK, Zero_Point, SS, OK);
         Check (not OK, "X25519 rejects all-zero/small-order shared secret");
      end;

      --  Ed25519 Sign & Verify
      declare
         PK  : Bytes_32;
         Sig : Bytes_64;
         Msg : constant Byte_Seq (0 .. 11) := (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12);
      begin
         Crypto.Ed25519_Public_From_Seed (Test_PKI.Server_Key_Seed, PK);
         Crypto.Ed25519_Sign (Test_PKI.Server_Key_Seed, Msg, Sig);
         Check (Crypto.Ed25519_Verify (PK, Msg, Sig), "Ed25519 sign/verify");
         Sig (0) := Sig (0) xor 1;
         Check (not Crypto.Ed25519_Verify (PK, Msg, Sig), "Ed25519 rejects tampered signature");
      end;

      --  SHA-512 streaming KATs & boundary tests
      declare
         ABC : constant Byte_Seq (0 .. 2) := (16#61#, 16#62#, 16#63#);
         Empty_Msg : constant Byte_Seq (1 .. 0) := (others => 0);
         Exp_Empty : constant Bytes_64 :=
           (16#CF#, 16#83#, 16#E1#, 16#35#, 16#7E#, 16#EF#, 16#B8#, 16#BD#,
            16#F1#, 16#54#, 16#28#, 16#50#, 16#D6#, 16#6D#, 16#80#, 16#07#,
            16#D6#, 16#20#, 16#E4#, 16#05#, 16#0B#, 16#57#, 16#15#, 16#DC#,
            16#83#, 16#F4#, 16#A9#, 16#21#, 16#D3#, 16#6C#, 16#E9#, 16#CE#,
            16#47#, 16#D0#, 16#D1#, 16#3C#, 16#5D#, 16#85#, 16#F2#, 16#B0#,
            16#FF#, 16#83#, 16#18#, 16#D2#, 16#87#, 16#7E#, 16#EC#, 16#2F#,
            16#63#, 16#B9#, 16#31#, 16#BD#, 16#47#, 16#41#, 16#7A#, 16#81#,
            16#A5#, 16#38#, 16#32#, 16#7A#, 16#F9#, 16#27#, 16#DA#, 16#3E#);
         Exp_ABC : constant Bytes_64 :=
           (16#DD#, 16#AF#, 16#35#, 16#A1#, 16#93#, 16#61#, 16#7A#, 16#BA#,
            16#CC#, 16#41#, 16#73#, 16#49#, 16#AE#, 16#20#, 16#41#, 16#31#,
            16#12#, 16#E6#, 16#FA#, 16#4E#, 16#89#, 16#A9#, 16#7E#, 16#A2#,
            16#0A#, 16#9E#, 16#EE#, 16#E6#, 16#4B#, 16#55#, 16#D3#, 16#9A#,
            16#21#, 16#92#, 16#99#, 16#2A#, 16#27#, 16#4F#, 16#C1#, 16#A8#,
            16#36#, 16#BA#, 16#3C#, 16#23#, 16#A3#, 16#FE#, 16#EB#, 16#BD#,
            16#45#, 16#4D#, 16#44#, 16#23#, 16#64#, 16#3C#, 16#E8#, 16#0E#,
            16#2A#, 16#9A#, 16#C9#, 16#4F#, 16#A5#, 16#4C#, 16#A4#, 16#9F#);
         D1, D2   : Bytes_64;
         Ctx      : Crypto.SHA512_Context;
         Boundary_Lens : constant array (1 .. 6) of N32 := (111, 112, 127, 128, 129, 256);
         Buf      : Byte_Seq (10 .. 265);
         All_Match : Boolean := True;
      begin
         Crypto.SHA512_Hash (Empty_Msg, D1);
         Check (Crypto.CT_Equal (D1, Exp_Empty), "SHA-512('') one-shot");
         Crypto.SHA512_Init (Ctx);
         Crypto.SHA512_Update (Ctx, Empty_Msg);
         Crypto.SHA512_Final (Ctx, D2);
         Check (Crypto.CT_Equal (D2, Exp_Empty), "SHA-512('') streaming");

         Crypto.SHA512_Hash (ABC, D1);
         Check (Crypto.CT_Equal (D1, Exp_ABC), "SHA-512('abc') one-shot");
         Crypto.SHA512_Init (Ctx);
         Crypto.SHA512_Update (Ctx, ABC (0 .. 0));
         Crypto.SHA512_Update (Ctx, ABC (1 .. 2));
         Crypto.SHA512_Final (Ctx, D2);
         Check (Crypto.CT_Equal (D2, Exp_ABC), "SHA-512('abc') streaming");

         for I in Buf'Range loop
            Buf (I) := Byte ((Natural (I) * 73 + 5) mod 256);
         end loop;

         for L of Boundary_Lens loop
            declare
               Slice : Byte_Seq renames Buf (Buf'First .. Buf'First + L - 1);
               Pos   : N32 := Slice'First;
            begin
               Crypto.SHA512_Hash (Slice, D1);
               Crypto.SHA512_Init (Ctx);
               while Pos <= Slice'Last loop
                  declare
                     Step : constant N32 := N32'Min (7, Slice'Last - Pos + 1);
                  begin
                     Crypto.SHA512_Update (Ctx, Slice (Pos .. Pos + Step - 1));
                     Pos := Pos + Step;
                  end;
               end loop;
               Crypto.SHA512_Final (Ctx, D2);
               if not Crypto.CT_Equal (D1, D2) then
                  All_Match := False;
               end if;
            end;
         end loop;
         Check (All_Match, "SHA-512 streaming matches one-shot across 111..256 B boundaries");
      end;

      --  RFC 8032 Section 7.1 Ed25519 vectors & Streaming Bootloader Firmware Verification
      declare
         T1_PK : constant Bytes_32 :=
           (16#D7#, 16#5A#, 16#98#, 16#01#, 16#82#, 16#B1#, 16#0A#, 16#B7#,
            16#D5#, 16#4B#, 16#FE#, 16#D3#, 16#C9#, 16#64#, 16#07#, 16#3A#,
            16#0E#, 16#E1#, 16#72#, 16#F3#, 16#DA#, 16#A6#, 16#23#, 16#25#,
            16#AF#, 16#02#, 16#1A#, 16#68#, 16#F7#, 16#07#, 16#51#, 16#1A#);
         T1_Sig : constant Bytes_64 :=
           (16#E5#, 16#56#, 16#43#, 16#00#, 16#C3#, 16#60#, 16#AC#, 16#72#,
            16#90#, 16#86#, 16#E2#, 16#CC#, 16#80#, 16#6E#, 16#82#, 16#8A#,
            16#84#, 16#87#, 16#7F#, 16#1E#, 16#B8#, 16#E5#, 16#D9#, 16#74#,
            16#D8#, 16#73#, 16#E0#, 16#65#, 16#22#, 16#49#, 16#01#, 16#55#,
            16#5F#, 16#B8#, 16#82#, 16#15#, 16#90#, 16#A3#, 16#3B#, 16#AC#,
            16#C6#, 16#1E#, 16#39#, 16#70#, 16#1C#, 16#F9#, 16#B4#, 16#6B#,
            16#D2#, 16#5B#, 16#F5#, 16#F0#, 16#59#, 16#5B#, 16#BE#, 16#24#,
            16#65#, 16#51#, 16#41#, 16#43#, 16#8E#, 16#7A#, 16#10#, 16#0B#);
         T2_PK : constant Bytes_32 :=
           (16#3D#, 16#40#, 16#17#, 16#C3#, 16#E8#, 16#43#, 16#89#, 16#5A#,
            16#92#, 16#B7#, 16#0A#, 16#A7#, 16#4D#, 16#1B#, 16#7E#, 16#BC#,
            16#9C#, 16#98#, 16#2C#, 16#CF#, 16#2E#, 16#C4#, 16#96#, 16#8C#,
            16#C0#, 16#CD#, 16#55#, 16#F1#, 16#2A#, 16#F4#, 16#66#, 16#0C#);
         T2_Sig : constant Bytes_64 :=
           (16#92#, 16#A0#, 16#09#, 16#A9#, 16#F0#, 16#D4#, 16#CA#, 16#B8#,
            16#72#, 16#0E#, 16#82#, 16#0B#, 16#5F#, 16#64#, 16#25#, 16#40#,
            16#A2#, 16#B2#, 16#7B#, 16#54#, 16#16#, 16#50#, 16#3F#, 16#8F#,
            16#B3#, 16#76#, 16#22#, 16#23#, 16#EB#, 16#DB#, 16#69#, 16#DA#,
            16#08#, 16#5A#, 16#C1#, 16#E4#, 16#3E#, 16#15#, 16#99#, 16#6E#,
            16#45#, 16#8F#, 16#36#, 16#13#, 16#D0#, 16#F1#, 16#1D#, 16#8C#,
            16#38#, 16#7B#, 16#2E#, 16#AE#, 16#B4#, 16#30#, 16#2A#, 16#EE#,
            16#B0#, 16#0D#, 16#29#, 16#16#, 16#12#, 16#BB#, 16#0C#, 16#00#);
         T3_PK : constant Bytes_32 :=
           (16#FC#, 16#51#, 16#CD#, 16#8E#, 16#62#, 16#18#, 16#A1#, 16#A3#,
            16#8D#, 16#A4#, 16#7E#, 16#D0#, 16#02#, 16#30#, 16#F0#, 16#58#,
            16#08#, 16#16#, 16#ED#, 16#13#, 16#BA#, 16#33#, 16#03#, 16#AC#,
            16#5D#, 16#EB#, 16#91#, 16#15#, 16#48#, 16#90#, 16#80#, 16#25#);
         T3_Sig : constant Bytes_64 :=
           (16#62#, 16#91#, 16#D6#, 16#57#, 16#DE#, 16#EC#, 16#24#, 16#02#,
            16#48#, 16#27#, 16#E6#, 16#9C#, 16#3A#, 16#BE#, 16#01#, 16#A3#,
            16#0C#, 16#E5#, 16#48#, 16#A2#, 16#84#, 16#74#, 16#3A#, 16#44#,
            16#5E#, 16#36#, 16#80#, 16#D7#, 16#DB#, 16#5A#, 16#C3#, 16#AC#,
            16#18#, 16#FF#, 16#9B#, 16#53#, 16#8D#, 16#16#, 16#F2#, 16#90#,
            16#AE#, 16#67#, 16#F7#, 16#60#, 16#98#, 16#4D#, 16#C6#, 16#59#,
            16#4A#, 16#7C#, 16#15#, 16#E9#, 16#71#, 16#6E#, 16#D2#, 16#8D#,
            16#C0#, 16#27#, 16#BE#, 16#CE#, 16#EA#, 16#1E#, 16#C4#, 16#0A#);
         --  OpenSSL 3.5.5 signature over 65,536-byte pattern ((I * 31 + 17) mod 256)
         FW_Sig : constant Bytes_64 :=
           (16#0B#, 16#5B#, 16#41#, 16#2B#, 16#24#, 16#B1#, 16#F1#, 16#2D#,
            16#72#, 16#ED#, 16#96#, 16#9F#, 16#57#, 16#9F#, 16#F3#, 16#7F#,
            16#E6#, 16#9C#, 16#FA#, 16#8D#, 16#79#, 16#33#, 16#55#, 16#D6#,
            16#F5#, 16#54#, 16#93#, 16#FE#, 16#AE#, 16#D7#, 16#CD#, 16#6A#,
            16#CB#, 16#F2#, 16#25#, 16#1E#, 16#2B#, 16#32#, 16#B5#, 16#9A#,
            16#D6#, 16#F8#, 16#C5#, 16#4C#, 16#CB#, 16#8F#, 16#B6#, 16#B9#,
            16#B8#, 16#37#, 16#A5#, 16#B1#, 16#33#, 16#09#, 16#C1#, 16#81#,
            16#D1#, 16#6C#, 16#69#, 16#A1#, 16#C7#, 16#0B#, 16#A0#, 16#05#);

         Empty_Msg : constant Byte_Seq (1 .. 0) := (others => 0);
         T2_Msg    : constant Byte_Seq (0 .. 0) := (0 => 16#72#);
         T3_Msg    : constant Byte_Seq (0 .. 1) := (16#AF#, 16#82#);
         Ctx       : Crypto.Ed25519_Verify_Context;
         Valid     : Boolean;

         FW_Size   : constant N32 := 65536;
         Chunk     : Byte_Seq (5 .. 260) := (others => 0);  --  256 B chunk, non-zero 'First

         function Verify_FW_Stream
           (PK         : Bytes_32;
            Sig        : Bytes_64;
            Total_Len  : N32;
            Flip_Idx   : I32;
            Unaligned  : Boolean) return Boolean
         is
            C         : Crypto.Ed25519_Verify_Context;
            Offset    : N32 := 0;
            Step_Sizes : constant array (0 .. 7) of N32 := (1, 7, 111, 112, 127, 128, 129, 255);
            Step_Idx  : Natural := 0;
            Res       : Boolean := False;
         begin
            Crypto.Ed25519_Verify_Init (C, PK, Sig);
            if Unaligned then
               Crypto.Ed25519_Verify_Update (C, Empty_Msg);
            end if;
            while Offset < Total_Len loop
               declare
                  Want : constant N32 :=
                    (if Unaligned then Step_Sizes (Step_Idx) else 256);
                  Take : constant N32 := N32'Min (Want, Total_Len - Offset);
               begin
                  for K in 0 .. Take - 1 loop
                     declare
                        Idx : constant N32 := Offset + K;
                        B   : Byte := Byte ((Natural (Idx) * 31 + 17) mod 256);
                     begin
                        if I32 (Idx) = Flip_Idx then
                           B := B xor 16#01#;
                        end if;
                        Chunk (Chunk'First + K) := B;
                     end;
                  end loop;
                  Crypto.Ed25519_Verify_Update (C, Chunk (Chunk'First .. Chunk'First + Take - 1));
                  Offset := Offset + Take;
                  Step_Idx := (Step_Idx + 1) mod Step_Sizes'Length;
               end;
            end loop;
            Crypto.Ed25519_Verify_Final (C, Res);
            return Res;
         end Verify_FW_Stream;
      begin
         --  RFC 8032 TEST 1 (empty message)
         Check (Crypto.Ed25519_Verify (T1_PK, Empty_Msg, T1_Sig), "RFC 8032 TEST 1 one-shot");
         Crypto.Ed25519_Verify_Init (Ctx, T1_PK, T1_Sig);
         Crypto.Ed25519_Verify_Update (Ctx, Empty_Msg);
         Crypto.Ed25519_Verify_Final (Ctx, Valid);
         Check (Valid and then not Crypto.Ed25519_Verify_Is_Active (Ctx),
                "RFC 8032 TEST 1 streaming");

         --  RFC 8032 TEST 2 (1-byte message)
         Check (Crypto.Ed25519_Verify (T2_PK, T2_Msg, T2_Sig), "RFC 8032 TEST 2 one-shot");
         Crypto.Ed25519_Verify_Init (Ctx, T2_PK, T2_Sig);
         Crypto.Ed25519_Verify_Update (Ctx, T2_Msg);
         Crypto.Ed25519_Verify_Final (Ctx, Valid);
         Check (Valid, "RFC 8032 TEST 2 streaming");

         --  RFC 8032 TEST 3 (2-byte message, 1 byte per Update)
         Crypto.Ed25519_Verify_Init (Ctx, T3_PK, T3_Sig);
         Crypto.Ed25519_Verify_Update (Ctx, T3_Msg (0 .. 0));
         Crypto.Ed25519_Verify_Update (Ctx, T3_Msg (1 .. 1));
         Crypto.Ed25519_Verify_Final (Ctx, Valid);
         Check (Valid, "RFC 8032 TEST 3 streaming 1-byte chunks");

         --  64 KB simulated bootloader firmware stream (exceeds Max_Sign_Bytes by 32x)
         Check (Verify_FW_Stream (T1_PK, FW_Sig, FW_Size, -1, False),
                "Bootloader 64 KB firmware stream (256 B chunks)");
         Check (Verify_FW_Stream (T1_PK, FW_Sig, FW_Size, -1, True),
                "Bootloader 64 KB firmware stream (unaligned 1..255 B chunks)");

         --  Single-bit flips at start, middle, end
         Check (not Verify_FW_Stream (T1_PK, FW_Sig, FW_Size, 0, False),
                "Bootloader rejects 1-bit flip at offset 0");
         Check (not Verify_FW_Stream (T1_PK, FW_Sig, FW_Size, 32768, False),
                "Bootloader rejects 1-bit flip at offset 32768");
         Check (not Verify_FW_Stream (T1_PK, FW_Sig, FW_Size, 65535, False),
                "Bootloader rejects 1-bit flip at offset 65535");

         --  Truncated & extended stream
         Check (not Verify_FW_Stream (T1_PK, FW_Sig, FW_Size - 1, -1, False),
                "Bootloader rejects truncated 65535 B stream");
         Check (not Verify_FW_Stream (T1_PK, FW_Sig, FW_Size + 1, -1, False),
                "Bootloader rejects extended 65537 B stream");

         --  Non-canonical S checks (malleable S + L, S = L, S = 0xFF..FF)
         declare
            L_Bytes : constant Bytes_32 :=
              (16#ED#, 16#D3#, 16#F5#, 16#5C#, 16#1A#, 16#63#, 16#12#, 16#58#,
               16#D6#, 16#9C#, 16#F7#, 16#A2#, 16#DE#, 16#F9#, 16#DE#, 16#14#,
               16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
               16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#10#);
            Malleable_Sig : Bytes_64 := FW_Sig;
            Sig_Eq_L      : Bytes_64 := FW_Sig;
            Sig_All_FF    : Bytes_64 := FW_Sig;
            Carry         : Unsigned_16 := 0;
         begin
            for I in Bytes_32'Range loop
               Carry := Unsigned_16 (Malleable_Sig (32 + I)) + Unsigned_16 (L_Bytes (I)) + Carry;
               Malleable_Sig (32 + I) := Byte (Carry and 16#FF#);
               Carry := Shift_Right (Carry, 8);
               Sig_Eq_L (32 + I) := L_Bytes (I);
               Sig_All_FF (32 + I) := 16#FF#;
            end loop;
            Check (not Verify_FW_Stream (T1_PK, Malleable_Sig, FW_Size, -1, False),
                   "Bootloader rejects non-canonical S + L signature");
            Check (not Verify_FW_Stream (T1_PK, Sig_Eq_L, FW_Size, -1, False),
                   "Bootloader rejects S = L signature");
            Check (not Verify_FW_Stream (T1_PK, Sig_All_FF, FW_Size, -1, False),
                   "Bootloader rejects S = 0xFF..FF signature");
         end;

         --  Invalid public key & context lifecycle safety
         declare
            Bad_PK    : constant Bytes_32 := (0 => 16#02#, others => 16#00#);  --  y=2 invalid curve point
            Fresh_Ctx : Crypto.Ed25519_Verify_Context;
         begin
            Check (not Verify_FW_Stream (Bad_PK, FW_Sig, FW_Size, -1, False),
                   "Bootloader rejects non-curve public key");

            Crypto.Ed25519_Verify_Final (Fresh_Ctx, Valid);
            Check (not Valid, "Ed25519_Verify_Final rejects uninitialized context");

            Crypto.Ed25519_Verify_Init (Ctx, T1_PK, T1_Sig);
            Crypto.Ed25519_Verify_Final (Ctx, Valid);
            Check (Valid, "Ed25519_Verify_Final succeeds once");
            Crypto.Ed25519_Verify_Final (Ctx, Valid);
            Check (not Valid, "Ed25519_Verify_Final rejects stale reuse");

            Crypto.Ed25519_Verify_Init (Ctx, T1_PK, T1_Sig);
            Crypto.Ed25519_Verify_Wipe (Ctx);
            Crypto.Ed25519_Verify_Final (Ctx, Valid);
            Check (not Valid, "Ed25519_Verify_Wipe invalidates context");
         end;
      end;

      --  AEAD ChaCha20-Poly1305 & AES-128-GCM
      for Suite in Cipher_Suite range Suite_AES_128_GCM_SHA256 .. Suite_ChaCha20_Poly1305_SHA256 loop
         if Suite = Suite_ChaCha20_Poly1305_SHA256 or else AEAD.AES_GCM_Supported then
            declare
               Ctx_A : AEAD.Key_Context;
               K     : constant Bytes_32 := (others => 16#42#);
               N     : constant Bytes_12 := (others => 16#13#);
               AAD   : constant Byte_Seq (0 .. 4) := (16#17#, 16#03#, 16#03#, 0, 20);
               Plain : constant Byte_Seq (0 .. 15) := (others => 16#AA#);
               Buf   : Byte_Seq (0 .. 15) := Plain;
               Tag   : Bytes_16;
               OK    : Boolean;
            begin
               AEAD.Prepare (Ctx_A, Suite, K, OK);
               Check (OK, "AEAD Prepare " & Suite'Image);
               AEAD.Encrypt_InPlace (Ctx_A, Buf, Tag, N, AAD);
               AEAD.Decrypt_InPlace (Ctx_A, Buf, OK, Tag, N, AAD);
               Check (OK and then Crypto.CT_Equal (Buf, Plain), "AEAD roundtrip " & Suite'Image);
               Tag (0) := Tag (0) xor 16#80#;
               AEAD.Decrypt_InPlace (Ctx_A, Buf, OK, Tag, N, AAD);
               Check (not OK and then (for all B of Buf => B = 0),
                      "AEAD tamper rejected & zeroed " & Suite'Image);
               AEAD.Clear (Ctx_A);
            end;
         end if;
      end loop;

      --  KEX PQ test if enabled
      if Profile.PQ_KEX_Enabled then
         declare
            KC        : KEX.KEX_State;
            Rand_C    : Byte_Seq (0 .. 95);
            Rand_S    : Byte_Seq (0 .. 63);
            C_Share   : KEX.Client_Share_Buf;
            C_Len     : N32;
            S_Share   : KEX.Server_Share_Buf;
            S_Len     : N32;
            SS_S, SS_C : KEX.Shared_Secret_Buf;
            SL_S, SL_C : N32;
            OK        : Boolean;
         begin
            Test_Rng (Rand_C, OK);
            Test_Rng (Rand_S, OK);
            KEX.Init (KC);
            KEX.Client_Generate (KC, Group_X25519MLKEM768, Rand_C, C_Share, C_Len, OK);
            Check (OK and then C_Len = 1216, "X25519MLKEM768 Client_Generate");
            KEX.Server_Respond
              (Group_X25519MLKEM768, C_Share (0 .. C_Len - 1), Rand_S,
               S_Share, S_Len, SS_S, SL_S, OK);
            Check (OK and then S_Len = 1120 and then SL_S = 64, "X25519MLKEM768 Server_Respond");
            KEX.Client_Finish
              (KC, Group_X25519MLKEM768, S_Share (0 .. S_Len - 1), SS_C, SL_C, OK);
            Check (OK and then SL_C = 64 and then Crypto.CT_Equal (SS_C, SS_S),
                   "X25519MLKEM768 shared secret match");
            KEX.Wipe (KC);
         end;
      end if;
   end Run_Crypto_Tests;

   ----------------------------------------------------------------------------
   --  2. X.509 Tests
   ----------------------------------------------------------------------------
   procedure Run_X509_Tests is
      OK       : Boolean;
      Cert     : X509.Parsed_Cert;
      Msg_Buf  : Wire.Handshake_Buffer := (others => 0);
      Msg_Len  : N32 := 0;
      Info     : Wire.Certificate_Info;
      Alert    : Alert_Code;
      Leaf_PK  : Bytes_32;
      Host     : Hostname_Type;
      Chain    : Wire.Cert_Chain_Array;
      Empty_C  : constant Byte_Seq (1 .. 0) := (others => 0);
      Now_2026 : constant X509.Date_Time := (2027, 1, 1, 12, 0, 0);
      Now_2040 : constant X509.Date_Time := (2040, 1, 1, 0, 0, 0);
   begin
      Put_Line ("=== X.509 Parser & Chain Tests ===");
      X509.Init_Trust_Store (Trust_Store);
      X509.Add_Root_Cert (Trust_Store, Test_PKI.CA_Cert_DER, OK);
      Check (OK and then Trust_Store.Count = 1, "Add Ed25519 Root CA to Trust_Store");

      X509.Parse_Certificate (Test_PKI.Server_Cert_DER, Cert, OK);
      Check (OK and then Cert.PK_Is_Ed25519 and then not Cert.Is_CA, "Parse Server Ed25519 cert");

      Chain (1).Len := N32 (Test_PKI.Server_Cert_DER'Length);
      Chain (1).Data (0 .. Chain (1).Len - 1) := Test_PKI.Server_Cert_DER;
      Wire.Build_Certificate (Msg_Buf, Msg_Len, Empty_C, Chain, 1, OK);
      Wire.Parse_Certificate (Msg_Buf (0 .. Msg_Len - 1), Info, Alert);
      Check (OK and then Info.Valid and then Info.Cert_Count = 1, "Build/Parse Certificate msg");

      Set_Hostname (Host, "localhost");
      X509.Verify_Peer_Chain
        (Msg_Buf, Info, Verify_Chain, Trust_Store, (others => 0), Host, True, Now_2026,
         Leaf_PK, Alert, OK);
      Check (OK and then Alert = Alert_None, "Verify_Peer_Chain DNS:localhost");

      Set_Hostname (Host, "127.0.0.1");
      X509.Verify_Peer_Chain
        (Msg_Buf, Info, Verify_Chain, Trust_Store, (others => 0), Host, True, Now_2026,
         Leaf_PK, Alert, OK);
      Check (OK, "Verify_Peer_Chain IP:127.0.0.1");

      Set_Hostname (Host, "evil.example.com");
      X509.Verify_Peer_Chain
        (Msg_Buf, Info, Verify_Chain, Trust_Store, (others => 0), Host, True, Now_2026,
         Leaf_PK, Alert, OK);
      Check (not OK and then Alert = Alert_Bad_Certificate, "Reject wrong hostname");

      Set_Hostname (Host, "localhost");
      X509.Verify_Peer_Chain
        (Msg_Buf, Info, Verify_Chain, Trust_Store, (others => 0), Host, True, Now_2040,
         Leaf_PK, Alert, OK);
      Check (not OK and then Alert = Alert_Certificate_Expired, "Reject expired cert in 2040");

      --  Untrusted CA cert
      Chain (1).Len := N32 (Test_PKI.Untrusted_Server_Cert_DER'Length);
      Chain (1).Data (0 .. Chain (1).Len - 1) := Test_PKI.Untrusted_Server_Cert_DER;
      Wire.Build_Certificate (Msg_Buf, Msg_Len, Empty_C, Chain, 1, OK);
      Wire.Parse_Certificate (Msg_Buf (0 .. Msg_Len - 1), Info, Alert);
      X509.Verify_Peer_Chain
        (Msg_Buf, Info, Verify_Chain, Trust_Store, (others => 0), Host, True, Now_2026,
         Leaf_PK, Alert, OK);
      Check (not OK and then Alert = Alert_Unknown_CA, "Reject untrusted CA");
   end Run_X509_Tests;

   ----------------------------------------------------------------------------
   --  3. Full TLS 1.3 In-Memory Loopback Helper
   ----------------------------------------------------------------------------
   procedure Drive_Handshake
     (C, S          : in out Session.TLS_Session;
      Flip_Cipher   : Boolean;
      C_Done, S_Done : out Boolean)
   is
      C_Act, S_Act : Action;
      Wire_Buf     : Byte_Seq (0 .. 4095);
      W_Len, Cons  : N32;
      Flipped      : Boolean := False;
   begin
      C_Done := False;
      S_Done := False;
      for Iter in 1 .. 200 loop
         if not C_Done then
            Client.Advance (C, C_Act);
            if C_Act = Act_Handshake_Done then
               C_Done := True;
            elsif C_Act = Act_Error or else C_Act = Act_Closed then
               exit;
            end if;
            while Client.Has_Output (C) loop
               Client.Drain_Output (C, Wire_Buf, W_Len);
               if W_Len > 0 then
                  if Flip_Cipher and then not Flipped and then C.Write_Keys.Active then
                     Wire_Buf (W_Len - 1) := Wire_Buf (W_Len - 1) xor 16#FF#;
                     Flipped := True;
                  end if;
                  declare
                     Off : N32 := 0;
                  begin
                     while Off < W_Len loop
                        Server.Feed_Input (S, Wire_Buf (Off .. W_Len - 1), Cons);
                        exit when Cons = 0;
                        Off := Off + Cons;
                     end loop;
                  end;
               end if;
            end loop;
         end if;

         if not S_Done then
            Server.Advance (S, S_Act);
            if S_Act = Act_Handshake_Done then
               S_Done := True;
            elsif S_Act = Act_Error or else S_Act = Act_Closed then
               exit;
            end if;
            while Server.Has_Output (S) loop
               Server.Drain_Output (S, Wire_Buf, W_Len);
               if W_Len > 0 then
                  declare
                     Off : N32 := 0;
                  begin
                     while Off < W_Len loop
                        Client.Feed_Input (C, Wire_Buf (Off .. W_Len - 1), Cons);
                        exit when Cons = 0;
                        Off := Off + Cons;
                     end loop;
                  end;
               end if;
            end loop;
         end if;

         exit when C_Done and then S_Done;
      end loop;
      if not (C_Done and then S_Done) then
         Put_Line ("    [diag] C.State=" & C.State'Image & " C.Alert=" & C.Last_Alert'Image
                   & " S.State=" & S.State'Image & " S.Alert=" & S.Last_Alert'Image);
      end if;
   end Drive_Handshake;

   procedure Transfer_App_Data
     (Sender_Is_Client : Boolean;
      Sender, Receiver : in out Session.TLS_Session;
      Payload          : Byte_Seq;
      Received         : out Byte_Seq;
      Recv_Len         : out N32)
   is
      Off      : N32 := 0;
      W_Len, Cons, Got : N32;
      OK       : Boolean;
      Wire_Buf : Byte_Seq (0 .. 4095);
      Tmp_Plain : Byte_Seq (0 .. 4095);
      Act      : Action;
   begin
      Received := (others => 0);
      Recv_Len := 0;

      while Off < N32 (Payload'Length) loop
         if Sender_Is_Client then
            Client.Write_Plaintext (Sender, Payload (Payload'First + Off .. Payload'Last), W_Len, OK);
         else
            Server.Write_Plaintext (Sender, Payload (Payload'First + Off .. Payload'Last), W_Len, OK);
         end if;
         exit when not OK or else W_Len = 0;
         Off := Off + W_Len;

         loop
            if Sender_Is_Client then
               Client.Advance (Sender, Act);
               exit when not Client.Has_Output (Sender);
               Client.Drain_Output (Sender, Wire_Buf, W_Len);
            else
               Server.Advance (Sender, Act);
               exit when not Server.Has_Output (Sender);
               Server.Drain_Output (Sender, Wire_Buf, W_Len);
            end if;

            declare
               F_Off : N32 := 0;
            begin
               while F_Off < W_Len loop
                  if Sender_Is_Client then
                     Server.Feed_Input (Receiver, Wire_Buf (F_Off .. W_Len - 1), Cons);
                  else
                     Client.Feed_Input (Receiver, Wire_Buf (F_Off .. W_Len - 1), Cons);
                  end if;
                  exit when Cons = 0;
                  F_Off := F_Off + Cons;
               end loop;
            end;

            loop
               if Sender_Is_Client then
                  Server.Advance (Receiver, Act);
                  exit when Act /= Act_Plaintext_Ready;
                  Server.Read_Plaintext (Receiver, Tmp_Plain, Got);
               else
                  Client.Advance (Receiver, Act);
                  exit when Act /= Act_Plaintext_Ready;
                  Client.Read_Plaintext (Receiver, Tmp_Plain, Got);
               end if;
               exit when Got = 0;
               for I in 0 .. Got - 1 loop
                  Received (Received'First + Recv_Len + I) := Tmp_Plain (I);
               end loop;
               Recv_Len := Recv_Len + Got;
            end loop;
         end loop;
      end loop;
   end Transfer_App_Data;

   procedure Run_Loopback_Test
     (Label          : String;
      Prefer_AES     : Boolean;
      Use_mTLS       : Boolean;
      Use_Pinning    : Boolean)
   is
      C, S   : Session.TLS_Session;
      C_Cfg  : Client.Client_Config;
      S_Cfg  : Server.Server_Config;
      OK, C_Done, S_Done : Boolean;
      Srv_PK : Bytes_32;
      Big_Tx : Byte_Seq (0 .. 4999);
      Big_Rx : Byte_Seq (0 .. 4999);
      Rx_Len : N32;
      Exp_Grp : constant KEX_Group :=
        (if Profile.PQ_KEX_Enabled then Group_X25519MLKEM768 else Group_X25519);
      Exp_Suite : constant Cipher_Suite :=
        (if Prefer_AES and then AEAD.AES_GCM_Supported
         then Suite_AES_128_GCM_SHA256
         else Suite_ChaCha20_Poly1305_SHA256);
   begin
      Put_Line ("=== Loopback: " & Label & " ===");
      Crypto.Ed25519_Public_From_Seed (Test_PKI.Server_Key_Seed, Srv_PK);

      C_Cfg.Rng           := Test_Rng'Unrestricted_Access;
      C_Cfg.Get_Time      := Time_Valid_2026'Unrestricted_Access;
      C_Cfg.Verify        := (if Use_Pinning then Verify_Pinned_PK else Verify_Chain);
      C_Cfg.Trust         := Trust_Store'Unrestricted_Access;
      C_Cfg.Pinned_PK     := Srv_PK;
      Set_Hostname (C_Cfg.Hostname, "localhost");
      Set_ALPN (C_Cfg.ALPN, "modbus");
      C_Cfg.Offer_AES_GCM := Prefer_AES;
      if Use_mTLS then
         C_Cfg.Identity :=
           (Enabled      => True,
            Leaf_DER     => Test_PKI.Client_Cert_DER'Unrestricted_Access,
            Interm_DER   => null,
            Ed25519_Seed => Test_PKI.Client_Key_Seed);
      end if;

      S_Cfg.Rng                 := Test_Rng'Unrestricted_Access;
      S_Cfg.Get_Time            := Time_Valid_2026'Unrestricted_Access;
      S_Cfg.Identity            :=
        (Enabled      => True,
         Leaf_DER     => Test_PKI.Server_Cert_DER'Unrestricted_Access,
         Interm_DER   => null,
         Ed25519_Seed => Test_PKI.Server_Key_Seed);
      S_Cfg.Require_Client_Auth := Use_mTLS;
      S_Cfg.Client_Verify       := Verify_Chain;
      S_Cfg.Client_Trust        := Trust_Store'Unrestricted_Access;
      Set_ALPN (S_Cfg.ALPN, "modbus");
      S_Cfg.Prefer_AES_GCM      := Prefer_AES;

      Client.Init (C, C_Cfg, OK);
      Check (OK, Label & " Client.Init");
      Server.Init (S, S_Cfg, OK);
      Check (OK, Label & " Server.Init");

      Drive_Handshake (C, S, Flip_Cipher => False, C_Done => C_Done, S_Done => S_Done);
      Check (C_Done and then S_Done, Label & " handshake completes");
      Check (Client.Negotiated_Group (C) = Exp_Grp and then Server.Negotiated_Group (S) = Exp_Grp,
             Label & " KEX group = " & Exp_Grp'Image);
      Check (Client.Negotiated_Suite (C) = Exp_Suite and then Server.Negotiated_Suite (S) = Exp_Suite,
             Label & " Suite = " & Exp_Suite'Image);

      --  5000-byte bidirectional multi-record echo (exceeds 2048 B record_size_limit)
      for I in Big_Tx'Range loop
         Big_Tx (I) := Byte ((I * 7 + 13) mod 256);
      end loop;
      Transfer_App_Data (True, C, S, Big_Tx, Big_Rx, Rx_Len);
      Check (Rx_Len = 5000 and then Crypto.CT_Equal (Big_Tx, Big_Rx),
             Label & " C->S 5000 B fragmented data");

      Transfer_App_Data (False, S, C, Big_Tx, Big_Rx, Rx_Len);
      Check (Rx_Len = 5000 and then Crypto.CT_Equal (Big_Tx, Big_Rx),
             Label & " S->C 5000 B fragmented data");

      --  Orderly close_notify
      Client.Close_Notify (C);
      declare
         Wire_Buf : Byte_Seq (0 .. 511);
         W_Len, Cons : N32;
         C_Act, S_Act : Action;
      begin
         Client.Advance (C, C_Act);
         if Client.Has_Output (C) then
            Client.Drain_Output (C, Wire_Buf, W_Len);
            Server.Feed_Input (S, Wire_Buf (0 .. W_Len - 1), Cons);
         end if;
         Server.Advance (S, S_Act);
         if Server.Has_Output (S) then
            Server.Drain_Output (S, Wire_Buf, W_Len);
            Client.Feed_Input (C, Wire_Buf (0 .. W_Len - 1), Cons);
         end if;
         Server.Advance (S, S_Act);
         Client.Advance (C, C_Act);
         Check (C_Act = Act_Closed and then S_Act = Act_Closed, Label & " close_notify");
      end;

      Client.Drop (C);
      Server.Drop (S);
   end Run_Loopback_Test;

   procedure Run_Negative_Protocol_Tests is
      C, S : Session.TLS_Session;
      C_Cfg : Client.Client_Config;
      S_Cfg : Server.Server_Config;
      OK, C_Done, S_Done : Boolean;
   begin
      Put_Line ("=== Negative Protocol Tests ===");

      --  1. Missing client certificate on mTLS server -> Alert_Certificate_Required
      C_Cfg.Rng      := Test_Rng'Unrestricted_Access;
      C_Cfg.Get_Time := Time_Valid_2026'Unrestricted_Access;
      C_Cfg.Verify   := Verify_Chain;
      C_Cfg.Trust    := Trust_Store'Unrestricted_Access;
      Set_Hostname (C_Cfg.Hostname, "localhost");

      S_Cfg.Rng := Test_Rng'Unrestricted_Access;
      S_Cfg.Get_Time := Time_Valid_2026'Unrestricted_Access;
      S_Cfg.Identity :=
        (Enabled => True, Leaf_DER => Test_PKI.Server_Cert_DER'Unrestricted_Access,
         Interm_DER => null, Ed25519_Seed => Test_PKI.Server_Key_Seed);
      S_Cfg.Require_Client_Auth := True;
      S_Cfg.Client_Verify := Verify_Chain;
      S_Cfg.Client_Trust := Trust_Store'Unrestricted_Access;

      Client.Init (C, C_Cfg, OK);
      Server.Init (S, S_Cfg, OK);
      Drive_Handshake (C, S, False, C_Done, S_Done);
      Check (not S_Done and then Server.Last_Alert (S) = Alert_Certificate_Required,
             "mTLS rejects missing client cert with Alert_Certificate_Required");
      Client.Drop (C);
      Server.Drop (S);

      --  2. Bit-flipped encrypted handshake record -> Alert_Bad_Record_Mac
      S_Cfg.Require_Client_Auth := False;
      Client.Init (C, C_Cfg, OK);
      Server.Init (S, S_Cfg, OK);
      Drive_Handshake (C, S, Flip_Cipher => True, C_Done => C_Done, S_Done => S_Done);
      Check (not C_Done and then not S_Done
             and then Server.Last_Alert (S) = Alert_Bad_Record_Mac,
             "Tampered ciphertext rejected with Alert_Bad_Record_Mac");
      Client.Drop (C);
      Server.Drop (S);

      --  3. Expired certificate rejected by client
      C_Cfg.Get_Time := Time_Expired_2040'Unrestricted_Access;
      Client.Init (C, C_Cfg, OK);
      Server.Init (S, S_Cfg, OK);
      Drive_Handshake (C, S, False, C_Done, S_Done);
      Check (not C_Done and then Client.Last_Alert (C) = Alert_Certificate_Expired,
             "Client rejects expired server cert with Alert_Certificate_Expired");
      Client.Drop (C);
      Server.Drop (S);
   end Run_Negative_Protocol_Tests;

begin
   Put_Line ("SPARKTLS Embedded Native Tests (PQ_KEX=" & Profile.PQ_KEX_Enabled'Image & ")");
   Run_Crypto_Tests;
   Run_X509_Tests;
   Run_Loopback_Test ("ChaCha20-Poly1305 + mTLS", Prefer_AES => False, Use_mTLS => True, Use_Pinning => False);
   if AEAD.AES_GCM_Supported then
      Run_Loopback_Test ("AES-128-GCM + Chain", Prefer_AES => True, Use_mTLS => False, Use_Pinning => False);
   end if;
   Run_Loopback_Test ("ChaCha20 + Pinned PK", Prefer_AES => False, Use_mTLS => False, Use_Pinning => True);
   Run_Negative_Protocol_Tests;

   Put_Line ("");
   if Failures = 0 then
      Put_Line ("ALL NATIVE TESTS PASSED");
   else
      Put_Line ("FAILED:" & Failures'Image);
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Test_Runner;
