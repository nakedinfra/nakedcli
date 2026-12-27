------------------------------------------------------------------------------
--  NakedCLI_Types — Core Bounded Types for Unified Naked Management        --
--  License: Apache-2.0 | SPARK_Mode => On                                  --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with Interfaces; use Interfaces;

package NakedCLI_Types is
   pragma Pure;

   Protocol_Version : constant Unsigned_16 := 2;
   Guest_ABI_Ver    : constant Unsigned_16 := 1;
   Package_Spec_Ver : constant Unsigned_16 := 2;

   --  Aligned with NakedHyper_Types bounds (no dynamic heap).
   Max_Cells                  : constant := 104;
   Max_Cores                  : constant := 16;
   Max_Guest_Cores            : constant := Max_Cores - 1;
   Max_Frames                 : constant := 256; --  256 x 2 MiB default window
   Hypervisor_Reserved_Frames : constant := 8;
   Frame_Size_Bytes           : constant Unsigned_64 := 16#0020_0000#;
   Max_Bus_Channels           : constant := 8;
   Max_Networks               : constant := 16;

   --  Fixed-point centi-CPU units: 1 = 0.01 CPU, 100 = 1.00 CPU (no floats!).
   Max_CPU_Centi   : constant := 100;
   subtype CPU_Centi     is Natural range 0 .. Max_CPU_Centi;
   subtype Valid_Centi   is Positive range 1 .. Max_CPU_Centi;
   subtype Reserve_Centi is Natural range 0 .. Max_CPU_Centi - 1;

   subtype Cell_ID       is Positive range 1 .. Max_Cells;
   subtype Core_ID       is Natural  range 0 .. Max_Cores - 1;
   subtype Guest_Core_ID is Core_ID  range 1 .. Max_Guest_Cores;
   subtype Frame_Index   is Natural  range 0 .. Max_Frames - 1;
   subtype Channel_ID    is Positive range 1 .. Max_Bus_Channels;

   subtype Byte is Unsigned_8;
   type Byte_Array is array (Positive range <>) of Byte;
   subtype Bytes_32 is Byte_Array (1 .. 32);
   subtype Bytes_64 is Byte_Array (1 .. 64);

   type Arch_Kind is (Arch_Unknown, Arch_X86_64, Arch_AArch64);
   type Sched_Mode is (Mode_Unassigned, Mode_Dedicated, Mode_Fractional);
   type Cell_Phase is (Cell_Empty, Cell_Staged, Cell_Running, Cell_Stopped, Cell_Faulted);
   type Role_Kind is (Role_None, Role_Viewer, Role_Operator, Role_Admin);

   type Op_Status is
     (Status_OK,
      Status_Invalid_Argument,
      Status_Auth_Failed,
      Status_Forbidden_Role,
      Status_Replay_Detected,
      Status_Rollback_Blocked,
      Status_Bad_Signature,
      Status_Bad_Digest,
      Status_Arch_Mismatch,
      Status_ABI_Mismatch,
      Status_CPU_Overcommit,
      Status_Memory_Overlap,
      Status_Out_Of_Capacity,
      Status_Invalid_State);

end NakedCLI_Types;
