with Interfaces; use Interfaces;
with SPARKTLS; use SPARKTLS;
with SPARKTLS.Session;
with SPARKTLS.X509;

package Qemu_Support is

   Trust  : aliased X509.Trust_Store;
   C_Sess : Session.TLS_Session;

   procedure Det_Rng (Buf : out Byte_Seq; OK : out Boolean);

   procedure Fixed_Time_2027
     (Year : out Natural; Month : out Positive; Day : out Positive;
      Hour, Minute, Second : out Natural; OK : out Boolean);

end Qemu_Support;
