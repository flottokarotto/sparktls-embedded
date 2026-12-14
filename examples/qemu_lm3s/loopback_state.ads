with SPARKTLS; use SPARKTLS;
with SPARKTLS.Session;

package Loopback_State is
   S_Sess   : Session.TLS_Session;
   Wire_Buf : Byte_Seq (0 .. 2079);
   Plain_Tx : Byte_Seq (0 .. 2559);
   Plain_Rx : Byte_Seq (0 .. 2559);
end Loopback_State;
