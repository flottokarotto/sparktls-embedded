with Ada.Command_Line;
with Ada.Streams;
with Ada.Streams.Stream_IO;
with Ada.Text_IO; use Ada.Text_IO;
with GNAT.Sockets;
with Interfaces; use Interfaces;
with SPARKTLS; use SPARKTLS;
with SPARKTLS.Server;
with SPARKTLS.Session;
with SPARKTLS.X509;
with Test_PKI;

procedure TLS_Server_Bin is
   package SIO renames Ada.Streams.Stream_IO;
   package GS  renames GNAT.Sockets;
   use type Ada.Streams.Stream_Element_Offset;

   procedure OS_Rng (Buf : out Byte_Seq; OK : out Boolean) is
      F    : SIO.File_Type;
      Raw  : Ada.Streams.Stream_Element_Array (1 .. Ada.Streams.Stream_Element_Offset (Buf'Length));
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

   Port       : GS.Port_Type := 4433;
   Use_mTLS   : Boolean := False;
   Prefer_AES : Boolean := False;
   ALPN       : ALPN_Type;

   Trust      : aliased X509.Trust_Store;
   Cfg        : Server.Server_Config;
   Sess       : Session.TLS_Session;
   OK         : Boolean;

   L_Sock, C_Sock : GS.Socket_Type;
   Addr, Peer     : GS.Sock_Addr_Type;
   Act            : Action;
   IO_Buf         : Ada.Streams.Stream_Element_Array (1 .. 4096);
   Last           : Ada.Streams.Stream_Element_Offset;
   Wire_Buf       : Byte_Seq (0 .. 4095);
   W_Len          : N32;
   Rx_Buf         : Byte_Seq (0 .. 4095) := (others => 0);
   Rx_Off         : N32 := 0;
   Rx_Len         : N32 := 0;

   procedure Flush_Out is
      Off  : N32;
      Sent : Ada.Streams.Stream_Element_Offset;
   begin
      while Server.Has_Output (Sess) loop
         Server.Drain_Output (Sess, Wire_Buf, W_Len);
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
               GS.Send_Socket (C_Sock, Chunk, Sent);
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
         GS.Receive_Socket (C_Sock, IO_Buf, Last);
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
         Server.Feed_Input (Sess, Rx_Buf (Rx_Off .. Rx_Len - 1), Cons);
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
   while Arg_Idx <= Ada.Command_Line.Argument_Count loop
      declare
         Arg : constant String := Ada.Command_Line.Argument (Arg_Idx);
      begin
         if Arg = "--port" and then Arg_Idx < Ada.Command_Line.Argument_Count then
            Arg_Idx := Arg_Idx + 1;
            Port := GS.Port_Type'Value (Ada.Command_Line.Argument (Arg_Idx));
         elsif Arg = "--mtls" then
            Use_mTLS := True;
         elsif Arg = "--aes" then
            Prefer_AES := True;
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

   Cfg.Rng                 := OS_Rng'Unrestricted_Access;
   Cfg.Identity            :=
     (Enabled      => True,
      Leaf_DER     => Test_PKI.Server_Cert_DER'Unrestricted_Access,
      Interm_DER   => null,
      Ed25519_Seed => Test_PKI.Server_Key_Seed);
   Cfg.Require_Client_Auth := Use_mTLS;
   Cfg.Client_Verify       := Verify_Chain;
   Cfg.Client_Trust        := Trust'Unrestricted_Access;
   Cfg.ALPN                := ALPN;
   Cfg.Prefer_AES_GCM      := Prefer_AES;

   Server.Init (Sess, Cfg, OK);
   if not OK then
      Put_Line (Standard_Error, "Server.Init failed");
      Ada.Command_Line.Set_Exit_Status (1);
      return;
   end if;

   GS.Create_Socket (L_Sock);
   GS.Set_Socket_Option (L_Sock, GS.Socket_Level, (GS.Reuse_Address, True));
   Addr.Addr := GS.Inet_Addr ("127.0.0.1");
   Addr.Port := Port;
   GS.Bind_Socket (L_Sock, Addr);
   GS.Listen_Socket (L_Sock, 1);

   Put_Line ("READY");
   Flush;

   GS.Accept_Socket (L_Sock, C_Sock, Peer);
   GS.Close_Socket (L_Sock);

   loop
      Server.Advance (Sess, Act);
      Flush_Out;
      exit when Act = Act_Handshake_Done;
      if Act = Act_Error or else Act = Act_Closed then
         Put_Line (Standard_Error, "ALERT=" & Server.Last_Alert (Sess)'Image
                   & " STATE=" & Sess.State'Image);
         Server.Drop (Sess);
         GS.Close_Socket (C_Sock);
         Ada.Command_Line.Set_Exit_Status (1);
         return;
      end if;
      if Act = Act_Need_Input then
         Feed_Once (EOF);
         if EOF then
            Put_Line (Standard_Error, "EOF during handshake ALERT=" & Server.Last_Alert (Sess)'Image);
            Server.Drop (Sess);
            GS.Close_Socket (C_Sock);
            Ada.Command_Line.Set_Exit_Status (1);
            return;
         end if;
      end if;
   end loop;

   Put_Line ("CONNECTED suite=" & Server.Negotiated_Suite (Sess)'Image
             & " group=" & Server.Negotiated_Group (Sess)'Image);
   Flush;

   --  Echo incoming application data until close_notify or EOF
   declare
      Plain_Rx : Byte_Seq (0 .. 2047);
      R_Len    : N32;
   begin
      loop
         Server.Advance (Sess, Act);
         Flush_Out;
         if Act = Act_Plaintext_Ready then
            Server.Read_Plaintext (Sess, Plain_Rx, R_Len);
            if R_Len > 0 then
               Server.Write_Plaintext (Sess, Plain_Rx (0 .. R_Len - 1), W_Len, OK);
               Flush_Out;
            end if;
         elsif Act = Act_Closed then
            exit;
         elsif Act = Act_Error then
            Put_Line (Standard_Error, "ALERT=" & Server.Last_Alert (Sess)'Image);
            Ada.Command_Line.Set_Exit_Status (1);
            exit;
         elsif Act = Act_Need_Input then
            Feed_Once (EOF);
            exit when EOF;
         end if;
      end loop;
   end;

   Server.Drop (Sess);
   GS.Close_Socket (C_Sock);
end TLS_Server_Bin;
