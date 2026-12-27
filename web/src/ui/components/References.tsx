import { referenceUrl } from "../references";
import { OutsideLink } from "./Marks";
import { Name } from "./Text";

/** References to public threat catalogues. Only recognised identifiers become links. */
export function References({ references }: { references: readonly string[] }) {
  return (
    <>
      {references.map((reference, i) => {
        const url = referenceUrl(reference);
        return (
          <span key={i}>
            {url === null ? (
              <Name text={reference} />
            ) : (
              <OutsideLink href={url}>
                <Name text={reference} />
              </OutsideLink>
            )}
          </span>
        );
      })}
    </>
  );
}
