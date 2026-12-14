--  Bare-metal ARM Cortex-M3/M4 QEMU TLS 1.3 Loopback Test (mTLS + AppData + close_notify)

with Interfaces; use Interfaces;
with Last_Chance_Handler;
with Loopback_State; use Loopback_State;
with Qemu_Support; use Qemu_Support;
with Semihosting;
with SPARKTLS; use SPARKTLS;
with SPARKTLS.Client;
with SPARKTLS.Profile;
with SPARKTLS.Server;
with SPARKTLS.X509;
with Test_PKI;

procedure Main_Loopback is
   C_Cfg    : Client.Client_Config;
   S_Cfg  : Server.Server_Config;
   C_Act  : Action;
   S_Act  : Action;
   C_Done : Boolean := False;
   S_Done : Boolean := False;
   OK     : Boolean := False;
   W_Len  : N32 := 0;
   Cons   : N32 := 0;
   All_OK : Boolean := True;

   procedure Pump_Client_To_Server is
      Off : N32;
   begin
      while Client.Has_Output (C_Sess) loop
         Client.Drain_Output (C_Sess, Wire_Buf, W_Len);
         Off := 0;
         while Off < W_Len loop
            Server.Feed_Input (S_Sess, Wire_Buf (Off .. W_Len - 1), Cons);
            exit when Cons = 0;
            Off := Off + Cons;
         end loop;
      end loop;
   end Pump_Client_To_Server;

   procedure Pump_Server_To_Client is
      Off : N32;
   begin
      while Server.Has_Output (S_Sess) loop
         Server.Drain_Output (S_Sess, Wire_Buf, W_Len);
         Off := 0;
         while Off < W_Len loop
            Client.Feed_Input (C_Sess, Wire_Buf (Off .. W_Len - 1), Cons);
            exit when Cons = 0;
            Off := Off + Cons;
         end loop;
      end loop;
   end Pump_Server_To_Client;

   procedure Check (Cond : Boolean; Label : String) is
   begin
      if Cond then
         Semihosting.Put_Line ("  [PASS] " & Label);
      else
         Semihosting.Put_Line ("  [FAIL] " & Label);
         All_OK := False;
      end if;
   end Check;

begin
   Last_Chance_Handler.Set_Output (Semihosting.Put_Byte'Access);
   Semihosting.Put_Line ("=== SPARKTLS Embedded QEMU Bare-Metal Test ===");
   if Profile.PQ_KEX_Enabled then
      Semihosting.Put_Line ("Profile: PQ_KEX=enabled (X25519MLKEM768)");
   else
      Semihosting.Put_Line ("Profile: PQ_KEX=disabled (X25519)");
   end if;

   X509.Init_Trust_Store (Trust);
   X509.Add_Root_Cert (Trust, Test_PKI.CA_Cert_DER, OK);
   Check (OK, "Trust_Store CA loaded");

   C_Cfg.Rng      := Det_Rng'Access;
   C_Cfg.Get_Time := Fixed_Time_2027'Access;
   C_Cfg.Verify   := Verify_Chain;
   C_Cfg.Trust    := Trust'Access;
   Set_Hostname (C_Cfg.Hostname, "localhost");
   Set_ALPN (C_Cfg.ALPN, "modbus");
   C_Cfg.Offer_AES_GCM := False;
   C_Cfg.Identity :=
     (Enabled      => True,
      Leaf_DER     => Test_PKI.Client_Cert_DER'Unrestricted_Access,
      Interm_DER   => null,
      Ed25519_Seed => Test_PKI.Client_Key_Seed);

   S_Cfg.Rng                 := Det_Rng'Access;
   S_Cfg.Get_Time            := Fixed_Time_2027'Access;
   S_Cfg.Identity            :=
     (Enabled      => True,
      Leaf_DER     => Test_PKI.Server_Cert_DER'Unrestricted_Access,
      Interm_DER   => null,
      Ed25519_Seed => Test_PKI.Server_Key_Seed);
   S_Cfg.Require_Client_Auth := True;
   S_Cfg.Client_Verify       := Verify_Chain;
   S_Cfg.Client_Trust        := Trust'Access;
   Set_ALPN (S_Cfg.ALPN, "modbus");

   Client.Init (C_Sess, C_Cfg, OK);
   Check (OK, "Client.Init");
   Server.Init (S_Sess, S_Cfg, OK);
   Check (OK, "Server.Init");

   for Iter in 1 .. 100 loop
      if not C_Done then
         Client.Advance (C_Sess, C_Act);
         if C_Act = Act_Handshake_Done then
            C_Done := True;
         elsif C_Act = Act_Error or else C_Act = Act_Closed then
            exit;
         end if;
         Pump_Client_To_Server;
      end if;

      if not S_Done then
         Server.Advance (S_Sess, S_Act);
         if S_Act = Act_Handshake_Done then
            S_Done := True;
         elsif S_Act = Act_Error or else S_Act = Act_Closed then
            exit;
         end if;
         Pump_Server_To_Client;
      end if;

      exit when C_Done and then S_Done;
   end loop;

   Check (C_Done and then S_Done, "TLS 1.3 mTLS handshake complete");

   for I in Plain_Tx'Range loop
      Plain_Tx (I) := Byte ((I * 11 + 3) mod 256);
   end loop;

   declare
      Tx_Off : N32 := 0;
      Rx_Len : N32 := 0;
      Got    : N32 := 0;
      Match  : Boolean := True;
   begin
      while Tx_Off < N32 (Plain_Tx'Length) loop
         Client.Write_Plaintext (C_Sess, Plain_Tx (Tx_Off .. Plain_Tx'Last), W_Len, OK);
         exit when not OK or else W_Len = 0;
         Tx_Off := Tx_Off + W_Len;
         Client.Advance (C_Sess, C_Act);
         Pump_Client_To_Server;
         loop
            Server.Advance (S_Sess, S_Act);
            exit when S_Act /= Act_Plaintext_Ready;
            Server.Read_Plaintext (S_Sess, Wire_Buf, Got);
            for I in N32 range 0 .. Got - 1 loop
               Plain_Rx (Rx_Len + I) := Wire_Buf (I);
            end loop;
            Rx_Len := Rx_Len + Got;
         end loop;
      end loop;
      if Rx_Len /= N32 (Plain_Tx'Length) then
         Match := False;
      else
         for I in Plain_Tx'Range loop
            if Plain_Tx (I) /= Plain_Rx (I) then
               Match := False;
            end if;
         end loop;
      end if;
      Check (Match, "C->S 2560 B fragmented payload verified");
   end;

   declare
      Tx_Off : N32 := 0;
      Rx_Len : N32 := 0;
      Got    : N32 := 0;
      Match  : Boolean := True;
   begin
      while Tx_Off < N32 (Plain_Tx'Length) loop
         Server.Write_Plaintext (S_Sess, Plain_Tx (Tx_Off .. Plain_Tx'Last), W_Len, OK);
         exit when not OK or else W_Len = 0;
         Tx_Off := Tx_Off + W_Len;
         Server.Advance (S_Sess, S_Act);
         Pump_Server_To_Client;
         loop
            Client.Advance (C_Sess, C_Act);
            exit when C_Act /= Act_Plaintext_Ready;
            Client.Read_Plaintext (C_Sess, Wire_Buf, Got);
            for I in N32 range 0 .. Got - 1 loop
               Plain_Rx (Rx_Len + I) := Wire_Buf (I);
            end loop;
            Rx_Len := Rx_Len + Got;
         end loop;
      end loop;
      if Rx_Len /= N32 (Plain_Tx'Length) then
         Match := False;
      else
         for I in Plain_Tx'Range loop
            if Plain_Tx (I) /= Plain_Rx (I) then
               Match := False;
            end if;
         end loop;
      end if;
      Check (Match, "S->C 2560 B fragmented payload verified");
   end;

   Client.Close_Notify (C_Sess);
   Client.Advance (C_Sess, C_Act);
   Pump_Client_To_Server;
   Server.Advance (S_Sess, S_Act);
   Pump_Server_To_Client;
   Server.Advance (S_Sess, S_Act);
   Client.Advance (C_Sess, C_Act);
   Check (C_Act = Act_Closed and then S_Act = Act_Closed, "Orderly close_notify");

   Client.Drop (C_Sess);
   Server.Drop (S_Sess);

   if All_OK then
      Semihosting.Put_Line ("=== ALL TESTS PASSED ===");
      Semihosting.Exit_App (0);
   else
      Semihosting.Put_Line ("=== TESTS FAILED ===");
      Semihosting.Exit_App (1);
   end if;
end Main_Loopback;
