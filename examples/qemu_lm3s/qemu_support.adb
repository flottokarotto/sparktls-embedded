package body Qemu_Support is

   PRNG_State : Unsigned_32 := 16#1234_5678#;

   procedure Det_Rng (Buf : out Byte_Seq; OK : out Boolean) is
   begin
      for I in Buf'Range loop
         PRNG_State := PRNG_State xor Shift_Left (PRNG_State, 13);
         PRNG_State := PRNG_State xor Shift_Right (PRNG_State, 17);
         PRNG_State := PRNG_State xor Shift_Left (PRNG_State, 5);
         Buf (I) := Byte (PRNG_State and 16#FF#);
      end loop;
      OK := True;
   end Det_Rng;

   procedure Fixed_Time_2027
     (Year : out Natural; Month : out Positive; Day : out Positive;
      Hour, Minute, Second : out Natural; OK : out Boolean)
   is
   begin
      Year := 2027; Month := 1; Day := 1;
      Hour := 12; Minute := 0; Second := 0;
      OK := True;
   end Fixed_Time_2027;

end Qemu_Support;
