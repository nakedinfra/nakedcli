------------------------------------------------------------------------------
--  NakedCLI_Admission — Deterministic CPU & Memory Admission Control       --
--  License: Apache-2.0 | SPARK_Mode => On                                  --
--                                                                          --
--  Matches NakedHyper's exact resource model (zero floating-point math):   --
--    * Dedicated cores (1:1 pinning, exclusive core ownership).            --
--    * Fractional cores (0.01..1.00 = 1..100 centi-CPUs + HV reserve).     --
--    * Disjoint 2 MiB frame ranges (frames 0..7 reserved for hypervisor).  --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with NakedCLI_Types; use NakedCLI_Types;

package NakedCLI_Admission is
   pragma Pure;

   type Core_State is record
      Mode          : Sched_Mode    := Mode_Unassigned;
      Reserve       : Reserve_Centi := 5;
      Used_Centi    : CPU_Centi     := 0;
   end record;

   type Core_Array is array (Guest_Core_ID) of Core_State;

   type Frame_Owner_Array is array (Frame_Index) of Natural; -- 0 = free, 1..Max_Cells = cell

   type Cluster_Resources is record
      Total_Guest_Cores : Guest_Core_ID     := 4;
      Cores             : Core_Array        := (others => (others => <>));
      Frame_Owner       : Frame_Owner_Array := (others => 0);
      Bus_Connected     : Boolean           := False;
   end record;

   function Resources_Well_Formed (R : Cluster_Resources) return Boolean is
     ((for all C in Guest_Core_ID =>
         R.Cores (C).Used_Centi + R.Cores (C).Reserve <= Max_CPU_Centi
         and then (if R.Cores (C).Mode = Mode_Dedicated then
                     R.Cores (C).Used_Centi <= Max_CPU_Centi))
      and then (for all F in 0 .. Hypervisor_Reserved_Frames - 1 =>
                  R.Frame_Owner (F) = 0));

   procedure Init_Resources
     (R           : out Cluster_Resources;
      Guest_Cores : Guest_Core_ID)
     with Post => Resources_Well_Formed (R);

   procedure Configure_Core
     (R       : in out Cluster_Resources;
      Core    : Guest_Core_ID;
      Mode    : Sched_Mode;
      Reserve : Reserve_Centi;
      Status  : out Op_Status)
     with Pre  => Resources_Well_Formed (R),
          Post => Resources_Well_Formed (R);

   procedure Admit_CPU
     (R      : in out Cluster_Resources;
      Core   : Guest_Core_ID;
      Centi  : Valid_Centi;
      Mode   : Sched_Mode;
      Status : out Op_Status)
     with Pre  => Resources_Well_Formed (R)
                  and then Mode in Mode_Dedicated | Mode_Fractional,
          Post => Resources_Well_Formed (R);

   procedure Release_CPU
     (R     : in out Cluster_Resources;
      Core  : Guest_Core_ID;
      Centi : Valid_Centi)
     with Pre  => Resources_Well_Formed (R),
          Post => Resources_Well_Formed (R);

   procedure Admit_Memory_Range
     (R      : in out Cluster_Resources;
      Cell   : Cell_ID;
      First  : Frame_Index;
      Count  : Positive;
      Status : out Op_Status)
     with Pre  => Resources_Well_Formed (R),
          Post => Resources_Well_Formed (R);

   procedure Release_Cell_Memory
     (R    : in out Cluster_Resources;
      Cell : Cell_ID)
     with Pre  => Resources_Well_Formed (R),
          Post => Resources_Well_Formed (R);

end NakedCLI_Admission;
