import { useEffect, useId, useRef, useState } from "react";
import { delayFromParts } from "./api";
export default function DelayInput({
  value,
  onChange,
  disabled = false,
  label = "Time before unlock",
}: {
  value: number | null;
  onChange: (value: number | null) => void;
  disabled?: boolean;
  label?: string;
}) {
  const id = useId();
  const fromValue=(minutes:number|null)=>({hours:String(Math.floor((minutes??0)/60)),minutes:String((minutes??0)%60)});
  // Keep the text as typed so either field can be temporarily empty.
  const [parts, setParts] = useState(()=>fromValue(value));
  // Track the last emitted value so parent updates don't reset the draft.
  const emitted=useRef(value);
  useEffect(() => {
    if(value!==emitted.current){emitted.current=value;setParts(fromValue(value));}
  }, [value]);
  const duration=delayFromParts(Number(parts.hours||0),Number(parts.minutes||0));
  const valid=duration!==null;
  function update(next: typeof parts) {
    setParts(next);
    const minutes=delayFromParts(Number(next.hours||0),Number(next.minutes||0));
    emitted.current=minutes;onChange(minutes);
  }
  return (
    <fieldset className="delay-input" disabled={disabled}>
      <legend>{label}</legend>
      <div className="delay-fields">
        <label htmlFor={`${id}-h`}>
          <input
            id={`${id}-h`}
            type="number"
            inputMode="numeric"
            step="1"
            min="0"
            max="24"
            value={parts.hours}
            onChange={(e) =>
              update({
                ...parts,
                hours: e.target.value,
              })
            }
            aria-invalid={!valid}
            aria-describedby={`${id}-hint`}
          />
          hours
        </label>
        <span aria-hidden="true">:</span>
        <label htmlFor={`${id}-m`}>
          <input
            id={`${id}-m`}
            type="number"
            inputMode="numeric"
            step="1"
            min="0"
            max="59"
            value={parts.minutes}
            onChange={(e) =>
              update({
                ...parts,
                minutes: e.target.value,
              })
            }
            aria-invalid={!valid}
            aria-describedby={`${id}-hint`}
          />
          minutes
        </label>
      </div>
      <small id={`${id}-hint`}>
        {valid
          ? "1 minute to 24 hours."
          : "Choose a duration between 1 minute and 24 hours."}
      </small>
    </fieldset>
  );
}
