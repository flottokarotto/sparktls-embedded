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
