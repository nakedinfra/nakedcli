------------------------------------------------------------------------------
--  NakedCLI_Admission — Body (SPARK_Mode => On)                            --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

package body NakedCLI_Admission is

   procedure Init_Resources
     (R           : out Cluster_Resources;
      Guest_Cores : Guest_Core_ID)
   is
   begin
      R.Total_Guest_Cores := Guest_Cores;
      for C in Guest_Core_ID loop
         R.Cores (C) := (Mode => Mode_Unassigned, Reserve => 5, Used_Centi => 0);
      end loop;
      for F in Frame_Index loop
         R.Frame_Owner (F) := 0;
      end loop;
      R.Bus_Connected := False;
   end Init_Resources;

   procedure Configure_Core
     (R       : in out Cluster_Resources;
      Core    : Guest_Core_ID;
      Mode    : Sched_Mode;
      Reserve : Reserve_Centi;
      Status  : out Op_Status)
   is
   begin
      if Core > R.Total_Guest_Cores or else Mode = Mode_Unassigned then
         Status := Status_Invalid_Argument;
         return;
      end if;
      if R.Cores (Core).Used_Centi > 0 then
         Status := Status_Invalid_State;
         return;
      end if;
      R.Cores (Core).Mode          := Mode;
      R.Cores (Core).Reserve       := (if Mode = Mode_Dedicated then 0 else Reserve);
      Status := Status_OK;
   end Configure_Core;

   procedure Admit_CPU
     (R      : in out Cluster_Resources;
      Core   : Guest_Core_ID;
      Centi  : Valid_Centi;
      Mode   : Sched_Mode;
      Status : out Op_Status)
   is
   begin
      if Core > R.Total_Guest_Cores then
         Status := Status_Out_Of_Capacity;
         return;
      end if;
      if R.Cores (Core).Mode /= Mode then
         Status := Status_Invalid_State;
         return;
      end if;
      if Mode = Mode_Dedicated then
         if Centi /= Max_CPU_Centi or else R.Cores (Core).Used_Centi /= 0 then
            Status := Status_CPU_Overcommit;
            return;
         end if;
         R.Cores (Core).Used_Centi := Max_CPU_Centi;
         Status := Status_OK;
      else
         if R.Cores (Core).Used_Centi + R.Cores (Core).Reserve + Centi > Max_CPU_Centi then
            Status := Status_CPU_Overcommit;
            return;
         end if;
         R.Cores (Core).Used_Centi := R.Cores (Core).Used_Centi + Centi;
         Status := Status_OK;
      end if;
   end Admit_CPU;

   procedure Release_CPU
     (R     : in out Cluster_Resources;
      Core  : Guest_Core_ID;
      Centi : Valid_Centi)
   is
   begin
      if R.Cores (Core).Used_Centi >= Centi then
         R.Cores (Core).Used_Centi := R.Cores (Core).Used_Centi - Centi;
      else
         R.Cores (Core).Used_Centi := 0;
      end if;
   end Release_CPU;

   procedure Admit_Memory_Range
     (R      : in out Cluster_Resources;
      Cell   : Cell_ID;
      First  : Frame_Index;
      Count  : Positive;
      Status : out Op_Status)
   is
   begin
      if First < Hypervisor_Reserved_Frames then
         Status := Status_Memory_Overlap;
         return;
      end if;
      if Count > Max_Frames - First then
         Status := Status_Out_Of_Capacity;
         return;
      end if;

      declare
         Last : constant Frame_Index := First + Count - 1;
      begin
         for F in First .. Last loop
            if R.Frame_Owner (F) /= 0 then
               Status := Status_Memory_Overlap;
               return;
            end if;
         end loop;
         for F in First .. Last loop
            R.Frame_Owner (F) := Cell;
         end loop;
      end;
      Status := Status_OK;
   end Admit_Memory_Range;

   procedure Release_Cell_Memory
     (R    : in out Cluster_Resources;
      Cell : Cell_ID)
   is
   begin
      for F in Hypervisor_Reserved_Frames .. Max_Frames - 1 loop
         if R.Frame_Owner (F) = Cell then
            R.Frame_Owner (F) := 0;
         end if;
      end loop;
   end Release_Cell_Memory;

end NakedCLI_Admission;
