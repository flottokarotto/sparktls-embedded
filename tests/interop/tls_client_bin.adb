with Ada.Command_Line;
with Ada.Streams;
with Ada.Streams.Stream_IO;
with Ada.Text_IO; use Ada.Text_IO;
with GNAT.Sockets;
with Interfaces; use Interfaces;
with SPARKTLS; use SPARKTLS;
with SPARKTLS.Client;
with SPARKTLS.Crypto;
with SPARKTLS.Session;
with SPARKTLS.X509;
with Test_PKI;

procedure TLS_Client_Bin is
   package SIO renames Ada.Streams.Stream_IO;
   package GS  renames GNAT.Sockets;
   use type Ada.Streams.Stream_Element_Offset;

   procedure OS_Rng (Buf : out Byte_Seq; OK : out Boolean) is
      F   : SIO.File_Type;
      Raw : Ada.Streams.Stream_Element_Array (1 .. Ada.Streams.Stream_Element_Offset (Buf'Length));
      Last : Ada.Streams.Stream_Element_Offset;
   begin
      OK := False;
      SIO.Open (F, SIO.In_File, "/dev/urandom");
      SIO.Read (F, Raw, Last);
      SIO.Close (F);
      if Natural (Last) = Buf'Length then
         for I in 0 .. N32 (Buf'Length) - 1 loop
            Buf (Buf'First + I) :=
              Byte (Raw (Ada.Streams.Stream_Element_Offset (I + 1)));
         end loop;
         OK := True;
      end if;
   exception
      when others =>
         if SIO.Is_Open (F) then
            SIO.Close (F);
         end if;
         OK := False;
   end OS_Rng;

   Host      : Hostname_Type;
   Port      : GS.Port_Type := 4433;
   Use_mTLS  : Boolean := False;
   Offer_AES : Boolean := False;
   Use_Pin   : Boolean := False;
   Insecure  : Boolean := False;
   ALPN      : ALPN_Type;

   Trust     : aliased X509.Trust_Store;
   Cfg       : Client.Client_Config;
   Sess      : Session.TLS_Session;
   OK        : Boolean;
   Srv_PK    : Bytes_32;

   Sock      : GS.Socket_Type;
   Addr      : GS.Sock_Addr_Type;
   Act       : Action;
   IO_Buf    : Ada.Streams.Stream_Element_Array (1 .. 4096);
   Last      : Ada.Streams.Stream_Element_Offset;
   Wire_Buf  : Byte_Seq (0 .. 4095);
   W_Len     : N32;
   Rx_Buf    : Byte_Seq (0 .. 4095) := (others => 0);
   Rx_Off    : N32 := 0;
   Rx_Len    : N32 := 0;

   procedure Flush_Out is
      Off  : N32;
      Sent : Ada.Streams.Stream_Element_Offset;
   begin
      while Client.Has_Output (Sess) loop
         Client.Drain_Output (Sess, Wire_Buf, W_Len);
         Off := 0;
         while Off < W_Len loop
            declare
               Chunk : Ada.Streams.Stream_Element_Array
                 (1 .. Ada.Streams.Stream_Element_Offset (W_Len - Off));
            begin
               for I in 0 .. W_Len - Off - 1 loop
                  Chunk (Ada.Streams.Stream_Element_Offset (I + 1)) :=
                    Ada.Streams.Stream_Element (Wire_Buf (Off + I));
               end loop;
               GS.Send_Socket (Sock, Chunk, Sent);
               exit when Sent = 0;
               Off := Off + N32 (Sent);
            end;
         end loop;
      end loop;
   end Flush_Out;

   procedure Feed_Once (Closed_EOF : out Boolean) is
      Cons : N32;
   begin
      Closed_EOF := False;
      if Rx_Off = Rx_Len then
         GS.Receive_Socket (Sock, IO_Buf, Last);
         if Last < IO_Buf'First then
            Closed_EOF := True;
            return;
         end if;
         Rx_Off := 0;
         Rx_Len := N32 (Last);
         for I in 0 .. Rx_Len - 1 loop
            Rx_Buf (I) := Byte (IO_Buf (Ada.Streams.Stream_Element_Offset (I + 1)));
         end loop;
      end if;

      while Rx_Off < Rx_Len loop
         Client.Feed_Input (Sess, Rx_Buf (Rx_Off .. Rx_Len - 1), Cons);
         exit when Cons = 0;
         Rx_Off := Rx_Off + Cons;
      end loop;
      if Rx_Off = Rx_Len then
         Rx_Off := 0;
         Rx_Len := 0;
      end if;
   end Feed_Once;

   Arg_Idx : Positive := 1;
   EOF     : Boolean := False;
begin
   Set_Hostname (Host, "localhost");
   while Arg_Idx <= Ada.Command_Line.Argument_Count loop
      declare
         Arg : constant String := Ada.Command_Line.Argument (Arg_Idx);
      begin
         if Arg = "--host" and then Arg_Idx < Ada.Command_Line.Argument_Count then
            Arg_Idx := Arg_Idx + 1;
            Set_Hostname (Host, Ada.Command_Line.Argument (Arg_Idx));
         elsif Arg = "--port" and then Arg_Idx < Ada.Command_Line.Argument_Count then
            Arg_Idx := Arg_Idx + 1;
            Port := GS.Port_Type'Value (Ada.Command_Line.Argument (Arg_Idx));
         elsif Arg = "--mtls" then
            Use_mTLS := True;
         elsif Arg = "--aes" then
            Offer_AES := True;
         elsif Arg = "--pin" then
            Use_Pin := True;
         elsif Arg = "--insecure" then
            Insecure := True;
         elsif Arg = "--alpn" and then Arg_Idx < Ada.Command_Line.Argument_Count then
            Arg_Idx := Arg_Idx + 1;
            Set_ALPN (ALPN, Ada.Command_Line.Argument (Arg_Idx));
         end if;
      end;
      Arg_Idx := Arg_Idx + 1;
   end loop;

   X509.Init_Trust_Store (Trust);
   X509.Add_Root_Cert (Trust, Test_PKI.CA_Cert_DER, OK);
   if not OK then
      Put_Line (Standard_Error, "Failed to add CA root");
      Ada.Command_Line.Set_Exit_Status (1);
      return;
   end if;
   Crypto.Ed25519_Public_From_Seed (Test_PKI.Server_Key_Seed, Srv_PK);

   Cfg.Rng           := OS_Rng'Unrestricted_Access;
   Cfg.Verify        := (if Insecure then Verify_None
                         elsif Use_Pin then Verify_Pinned_PK
                         else Verify_Chain);
   Cfg.Trust         := Trust'Unrestricted_Access;
   Cfg.Pinned_PK     := Srv_PK;
   Cfg.Hostname      := Host;
   Cfg.ALPN          := ALPN;
   Cfg.Offer_AES_GCM := Offer_AES;
   if Use_mTLS then
      Cfg.Identity :=
        (Enabled      => True,
         Leaf_DER     => Test_PKI.Client_Cert_DER'Unrestricted_Access,
         Interm_DER   => null,
         Ed25519_Seed => Test_PKI.Client_Key_Seed);
   end if;

   Client.Init (Sess, Cfg, OK);
   if not OK then
      Put_Line (Standard_Error, "Client.Init failed");
      Ada.Command_Line.Set_Exit_Status (1);
      return;
   end if;

   GS.Create_Socket (Sock);
   Addr.Addr := GS.Inet_Addr ("127.0.0.1");
   Addr.Port := Port;
   GS.Connect_Socket (Sock, Addr);

   --  Handshake loop
   loop
      Client.Advance (Sess, Act);
      Flush_Out;
      exit when Act = Act_Handshake_Done;
      if Act = Act_Error or else Act = Act_Closed then
         Put_Line (Standard_Error, "ALERT=" & Client.Last_Alert (Sess)'Image
                   & " STATE=" & Sess.State'Image);
         Client.Drop (Sess);
         GS.Close_Socket (Sock);
         Ada.Command_Line.Set_Exit_Status (1);
         return;
      end if;
      if Act = Act_Need_Input then
         Feed_Once (EOF);
         if EOF then
            Put_Line (Standard_Error, "EOF during handshake ALERT=" & Client.Last_Alert (Sess)'Image);
            Client.Drop (Sess);
            GS.Close_Socket (Sock);
            Ada.Command_Line.Set_Exit_Status (1);
            return;
         end if;
      end if;
   end loop;

   Put_Line ("CONNECTED suite=" & Client.Negotiated_Suite (Sess)'Image
             & " group=" & Client.Negotiated_Group (Sess)'Image);
   Flush;

   --  Send PING and wait for response (or peer close_notify)
   declare
      Ping : constant String := "PING_FROM_SPARKTLS" & ASCII.LF;
      P_Bytes : Byte_Seq (0 .. Ping'Length - 1);
      Plain_Rx : Byte_Seq (0 .. 2047);
      R_Len : N32;
      Got_Reply : Boolean := False;
   begin
      for I in Ping'Range loop
         P_Bytes (N32 (I - Ping'First)) := Byte (Character'Pos (Ping (I)));
      end loop;
      Client.Write_Plaintext (Sess, P_Bytes, W_Len, OK);
      if not OK then
         Put_Line (Standard_Error, "Write_Plaintext failed");
         Ada.Command_Line.Set_Exit_Status (1);
         return;
      end if;
      Flush_Out;

      for Iter in 1 .. 50 loop
         Client.Advance (Sess, Act);
         Flush_Out;
         if Act = Act_Plaintext_Ready then
            Client.Read_Plaintext (Sess, Plain_Rx, R_Len);
            if R_Len > 0 then
               declare
                  S_Out : String (1 .. Natural (R_Len));
               begin
                  for I in 0 .. R_Len - 1 loop
                     S_Out (Natural (I) + 1) := Character'Val (Plain_Rx (I));
                  end loop;
                  Put ("ECHO=" & S_Out);
                  Got_Reply := True;
                  exit;
               end;
            end if;
         elsif Act = Act_Closed then
            exit;
         elsif Act = Act_Error then
            Put_Line (Standard_Error, "ALERT=" & Client.Last_Alert (Sess)'Image);
            Client.Drop (Sess);
            GS.Close_Socket (Sock);
            Ada.Command_Line.Set_Exit_Status (1);
            return;
         elsif Act = Act_Need_Input then
            Feed_Once (EOF);
            exit when EOF;
         end if;
      end loop;

      Client.Close_Notify (Sess);
      Client.Advance (Sess, Act);
      Flush_Out;
      if not Got_Reply then
         Put_Line ("NO_REPLY");
      end if;
   end;

   Client.Drop (Sess);
   GS.Close_Socket (Sock);
end TLS_Client_Bin;
