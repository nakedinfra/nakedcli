------------------------------------------------------------------------------
--  NakedCLI_Protocol — Bounded Wire Protocol (NakedHyper v1 + Extended v2) --
--  License: Apache-2.0 | SPARK_Mode => On                                  --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with Interfaces;     use Interfaces;
with NakedCLI_Types; use NakedCLI_Types;

package NakedCLI_Protocol is
   pragma Pure;

   --  Exact NakedHyper signed control framing (72 B header + payload):
   --    [1..64]   Ed25519 signature over [65..End]
   --    [65..72]  64-bit big-endian monotonic anti-replay nonce
   --    [73..End] Opcode + arguments
   Ed25519_Sig_Len   : constant := 64;
   Nonce_Len         : constant := 8;
   Signed_Hdr_Len    : constant := Ed25519_Sig_Len + Nonce_Len; -- 72 B
   Max_Payload_Len   : constant := 256;
   Max_Signed_Len    : constant := Signed_Hdr_Len + Max_Payload_Len;

   --  Exact NakedHyper v1 Cell Manifest (108 bytes)
   Cell_Manifest_V1_Len : constant := 108;
   subtype Manifest_V1_Bytes is Byte_Array (1 .. Cell_Manifest_V1_Len);

   --  NakedHyper v1 opcodes (1..10, exact match with nakedhyper_control.ads)
   Op_Boot_Cell       : constant Byte := 1;
   Op_Begin_Restart   : constant Byte := 2;
   Op_Complete_Reload : constant Byte := 3;
   Op_Connect_Bus     : constant Byte := 4;
   Op_Arm_Fault_Test  : constant Byte := 5;
   Op_System_Poweroff : constant Byte := 6;
   Op_Reset_Topology  : constant Byte := 7;
   Op_Config_Core     : constant Byte := 8;
   Op_Admit_Cell      : constant Byte := 9;
   Op_Set_NonCoop     : constant Byte := 10;

   --  NakedCLI v2 remote management extension opcodes (16..27)
   Op_Stage_Chunk     : constant Byte := 16;
   Op_Stage_Commit    : constant Byte := 17;
   Op_Cell_Stop       : constant Byte := 18;
   Op_Cell_Remove     : constant Byte := 19;
   Op_Cell_Scale      : constant Byte := 20;
   Op_Cell_Rollback   : constant Byte := 21;
   Op_Get_Telemetry   : constant Byte := 22;
   Op_Get_Logs        : constant Byte := 23;
   Op_Get_Events      : constant Byte := 24;
   Op_Net_Create      : constant Byte := 25;
   Op_Net_Attach      : constant Byte := 26;
   Op_Net_Detach      : constant Byte := 27;

   --  Role-based fail-closed authorization check.
   function Role_Permits_Opcode (Role : Role_Kind; Op : Byte) return Boolean;

   --  Encode/decode big-endian integers without UB.
   procedure Put_U64_BE (Val : Unsigned_64; Buf : in out Byte_Array; Pos : Positive)
     with Pre => Pos >= Buf'First and then Pos <= Buf'Last - 7;

   function Get_U64_BE (Buf : Byte_Array; Pos : Positive) return Unsigned_64
     with Pre => Pos >= Buf'First and then Pos <= Buf'Last - 7;

   procedure Put_U32_BE (Val : Unsigned_32; Buf : in out Byte_Array; Pos : Positive)
     with Pre => Pos >= Buf'First and then Pos <= Buf'Last - 3;

   function Get_U32_BE (Buf : Byte_Array; Pos : Positive) return Unsigned_32
     with Pre => Pos >= Buf'First and then Pos <= Buf'Last - 3;

   --  Validate anti-replay monotonic nonce and role before dispatching.
   procedure Validate_Control_Header
     (Role       : Role_Kind;
      Last_Nonce : in out Unsigned_64;
      Frame      : Byte_Array;
      Op_Out     : out Byte;
      Status     : out Op_Status)
     with Post =>
       (if Status = Status_OK then
           Op_Out /= 0 and then Last_Nonce > Last_Nonce'Old
        else
           Last_Nonce = Last_Nonce'Old);

   --  Check versioned v1 cell manifest compatibility (seq anti-rollback & cell).
   procedure Validate_Manifest_V1_Fields
     (Manifest      : Manifest_V1_Bytes;
      Expected_Cell : Cell_ID;
      Installed_Seq : Unsigned_64;
      Allow_Rollback : Boolean;
      Build_Seq_Out : out Unsigned_64;
      Status        : out Op_Status);

end NakedCLI_Protocol;
