import type { ComponentProps } from "react";
import { Checkbox } from "../../workbench";

type Props = Pick<ComponentProps<typeof Checkbox>, "checked" | "onChange" | "disabled"> & { paused?: boolean };

export function GroupEnrollmentCheckbox({ paused = false, ...props }: Props) {
  return (
    <div className="wb-form-stack">
      <Checkbox
        {...props}
        label="Automatically add new Microsoft users"
        description="Adds new accounts at their first Microsoft sign-in; membership stays after Microsoft membership ends."
      />
      {paused ? <p className="pt-prose">Paused while the group is disabled.</p> : null}
    </div>
  );
}
