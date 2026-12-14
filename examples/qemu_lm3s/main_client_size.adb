--  Minimal bare-metal TLS 1.3 Client-only target for Flash/RAM/Stack sizing.
--  Links SPARKTLS.Client + X.509 + crypto without any Server code.

with Last_Chance_Handler;
with Qemu_Support;
with Semihosting;
with SPARKTLS; use SPARKTLS;
with SPARKTLS.Client;
with SPARKTLS.X509;
with Test_PKI;

procedure Main_Client_Size is
   Cfg   : Client.Client_Config;
   Act   : Action;
   Out_B : Byte_Seq (0 .. 127);
   W_Len : N32;
   OK    : Boolean;
begin
   Last_Chance_Handler.Set_Output (Semihosting.Put_Byte'Access);
   X509.Init_Trust_Store (Qemu_Support.Trust);
   X509.Add_Root_Cert (Qemu_Support.Trust, Test_PKI.CA_Cert_DER, OK);
   if not OK then
      Semihosting.Exit_App (1);
   end if;

   Cfg.Rng      := Qemu_Support.Det_Rng'Access;
   Cfg.Verify   := Verify_Chain;
   Cfg.Trust    := Qemu_Support.Trust'Access;
   Set_Hostname (Cfg.Hostname, "localhost");
   Cfg.Identity :=
     (Enabled      => True,
      Leaf_DER     => Test_PKI.Client_Cert_DER'Unrestricted_Access,
      Interm_DER   => null,
      Ed25519_Seed => Test_PKI.Client_Key_Seed);

   Client.Init (Qemu_Support.C_Sess, Cfg, OK);
   if OK then
      Client.Advance (Qemu_Support.C_Sess, Act);
      if Client.Has_Output (Qemu_Support.C_Sess) then
         Client.Drain_Output (Qemu_Support.C_Sess, Out_B, W_Len);
      end if;
      Client.Write_Plaintext (Qemu_Support.C_Sess, Out_B (0 .. 15), W_Len, OK);
      Client.Read_Plaintext (Qemu_Support.C_Sess, Out_B, W_Len);
      Client.Close_Notify (Qemu_Support.C_Sess);
   end if;
   Client.Drop (Qemu_Support.C_Sess);
   Semihosting.Exit_App (0);
end Main_Client_Size;
