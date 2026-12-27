------------------------------------------------------------------------------
--  NakedCLI_Protocol — Body (SPARK_Mode => On)                             --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

package body NakedCLI_Protocol is

   function Role_Permits_Opcode (Role : Role_Kind; Op : Byte) return Boolean is
   begin
      case Role is
         when Role_None =>
            return False;
         when Role_Viewer =>
            return Op in Op_Get_Telemetry | Op_Get_Logs | Op_Get_Events;
         when Role_Operator =>
            return Op in Op_Boot_Cell | Op_Begin_Restart | Op_Cell_Stop |
                         Op_Get_Telemetry | Op_Get_Logs | Op_Get_Events;
         when Role_Admin =>
            return Op in Op_Boot_Cell .. Op_Set_NonCoop |
                         Op_Stage_Chunk .. Op_Net_Detach;
      end case;
   end Role_Permits_Opcode;

   procedure Put_U64_BE (Val : Unsigned_64; Buf : in out Byte_Array; Pos : Positive) is
   begin
      for I in 0 .. 7 loop
         Buf (Pos + I) := Byte (Shift_Right (Val, (7 - I) * 8) and 16#FF#);
      end loop;
   end Put_U64_BE;

   function Get_U64_BE (Buf : Byte_Array; Pos : Positive) return Unsigned_64 is
      Res : Unsigned_64 := 0;
   begin
      for I in 0 .. 7 loop
         Res := Shift_Left (Res, 8) or Unsigned_64 (Buf (Pos + I));
      end loop;
      return Res;
   end Get_U64_BE;

   procedure Put_U32_BE (Val : Unsigned_32; Buf : in out Byte_Array; Pos : Positive) is
   begin
      for I in 0 .. 3 loop
         Buf (Pos + I) := Byte (Shift_Right (Val, (3 - I) * 8) and 16#FF#);
      end loop;
   end Put_U32_BE;

   function Get_U32_BE (Buf : Byte_Array; Pos : Positive) return Unsigned_32 is
      Res : Unsigned_32 := 0;
   begin
      for I in 0 .. 3 loop
         Res := Shift_Left (Res, 8) or Unsigned_32 (Buf (Pos + I));
      end loop;
      return Res;
   end Get_U32_BE;

   procedure Validate_Control_Header
     (Role       : Role_Kind;
      Last_Nonce : in out Unsigned_64;
      Frame      : Byte_Array;
      Op_Out     : out Byte;
      Status     : out Op_Status)
   is
      Nonce : Unsigned_64;
      Op    : Byte;
   begin
      Op_Out := 0;
      Status := Status_Invalid_Argument;

      if Frame'Length <= Signed_Hdr_Len or else Frame'Length > Max_Signed_Len then
         return;
      end if;

      Nonce := Get_U64_BE (Frame, Frame'First + Ed25519_Sig_Len);
      Op    := Frame (Frame'First + Signed_Hdr_Len);

      if not Role_Permits_Opcode (Role, Op) then
         Status := Status_Forbidden_Role;
         return;
      end if;

      if Nonce <= Last_Nonce then
         Status := Status_Replay_Detected;
         return;
      end if;

      Last_Nonce := Nonce;
      Op_Out     := Op;
      Status     := Status_OK;
   end Validate_Control_Header;

   procedure Validate_Manifest_V1_Fields
     (Manifest       : Manifest_V1_Bytes;
      Expected_Cell  : Cell_ID;
      Installed_Seq  : Unsigned_64;
      Allow_Rollback : Boolean;
      Build_Seq_Out  : out Unsigned_64;
      Status         : out Op_Status)
   is
      Target_Raw : constant Unsigned_32 := Get_U32_BE (Manifest, 65);
      Build_Seq  : constant Unsigned_64 := Get_U64_BE (Manifest, 69);
   begin
      Build_Seq_Out := 0;
      if Target_Raw /= Unsigned_32 (Expected_Cell) then
         Status := Status_Invalid_Argument;
         return;
      end if;
      if Build_Seq = 0 then
         Status := Status_Rollback_Blocked;
         return;
      end if;
      if not Allow_Rollback and then Build_Seq <= Installed_Seq then
         Status := Status_Rollback_Blocked;
         return;
      end if;
      Build_Seq_Out := Build_Seq;
      Status        := Status_OK;
   end Validate_Manifest_V1_Fields;

end NakedCLI_Protocol;
