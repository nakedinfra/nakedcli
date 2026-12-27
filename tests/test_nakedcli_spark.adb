with Ada.Text_IO;        use Ada.Text_IO;
with Interfaces;         use Interfaces;
with NakedCLI_Types;     use NakedCLI_Types;
with NakedCLI_Protocol;  use NakedCLI_Protocol;
with NakedCLI_Admission; use NakedCLI_Admission;

procedure Test_NakedCLI_Spark is
   procedure Check (Cond : Boolean; Msg : String) is
   begin
      if not Cond then
         Put_Line ("[FAIL] " & Msg);
         raise Program_Error with Msg;
      end if;
   end Check;

   R          : Cluster_Resources;
   St         : Op_Status;
   Last_Nonce : Unsigned_64 := 0;
   Frame      : Byte_Array (1 .. Signed_Hdr_Len + 10) := (others => 0);
   Op_Out     : Byte;
   Manifest   : Manifest_V1_Bytes := (others => 0);
   Seq_Out    : Unsigned_64;
begin
   --  1. Protocol RBAC & anti-replay nonce validation
   Put_U64_BE (10, Frame, 65);
   Frame (73) := Op_Admit_Cell;
   Validate_Control_Header (Role_Viewer, Last_Nonce, Frame, Op_Out, St);
   Check (St = Status_Forbidden_Role and then Last_Nonce = 0, "viewer cannot admit cell");

   Validate_Control_Header (Role_Admin, Last_Nonce, Frame, Op_Out, St);
   Check (St = Status_OK and then Op_Out = Op_Admit_Cell and then Last_Nonce = 10, "admin accepted nonce 10");

   Validate_Control_Header (Role_Admin, Last_Nonce, Frame, Op_Out, St);
   Check (St = Status_Replay_Detected and then Last_Nonce = 10, "replay nonce 10 rejected");

   --  2. Manifest v1 anti-rollback & cell match check
   Put_U32_BE (1, Manifest, 65);
   Put_U64_BE (5, Manifest, 69);
   Validate_Manifest_V1_Fields (Manifest, 1, 4, False, Seq_Out, St);
   Check (St = Status_OK and then Seq_Out = 5, "manifest seq 5 > 4 ok");

   Validate_Manifest_V1_Fields (Manifest, 1, 5, False, Seq_Out, St);
   Check (St = Status_Rollback_Blocked, "manifest rollback blocked");

   Validate_Manifest_V1_Fields (Manifest, 1, 5, True, Seq_Out, St);
   Check (St = Status_OK, "authorized rollback permitted");

   --  3. Dedicated + fractional CPU & disjoint memory admission
   Init_Resources (R, Guest_Cores => 4);
   Configure_Core (R, 1, Mode_Dedicated, 0, St);
   Check (St = Status_OK, "core 1 dedicated");
   Configure_Core (R, 2, Mode_Fractional, 5, St);
   Check (St = Status_OK, "core 2 fractional reserve=5%");

   Admit_CPU (R, 1, 100, Mode_Dedicated, St);
   Check (St = Status_OK, "admit 1.00 on core 1");
   Admit_CPU (R, 1, 100, Mode_Dedicated, St);
   Check (St = Status_CPU_Overcommit, "reject overcommit on dedicated core 1");

   Admit_CPU (R, 2, 50, Mode_Fractional, St);
   Check (St = Status_OK, "admit 0.50 on core 2");
   Admit_CPU (R, 2, 45, Mode_Fractional, St);
   Check (St = Status_OK, "admit 0.45 on core 2 (95% used + 5% reserve)");
   Admit_CPU (R, 2, 1, Mode_Fractional, St);
   Check (St = Status_CPU_Overcommit, "reject 0.01 exceeding reserve on core 2");

   --  Memory isolation checks
   Admit_Memory_Range (R, 1, 0, 2, St);
   Check (St = Status_Memory_Overlap, "hypervisor frames 0..7 protected");
   Admit_Memory_Range (R, 1, 8, 16, St);
   Check (St = Status_OK, "cell 1 gets frames 8..23");
   Admit_Memory_Range (R, 2, 20, 4, St);
   Check (St = Status_Memory_Overlap, "overlapping memory rejected");
   Admit_Memory_Range (R, 2, 24, 8, St);
   Check (St = Status_OK, "cell 2 gets disjoint frames 24..31");
   Release_Cell_Memory (R, 1);
   Admit_Memory_Range (R, 3, 8, 4, St);
   Check (St = Status_OK, "reclaimed cell 1 frames reusable");

   Put_Line ("[ALL PASS] NakedCLI SPARK core (protocol, RBAC, anti-replay, anti-rollback, admission).");
end Test_NakedCLI_Spark;
