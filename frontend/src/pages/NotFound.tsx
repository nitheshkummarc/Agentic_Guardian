// Unknown route.

import { ButtonLink, Empty, Sheet } from "../components/ui";

export function NotFound() {
  return (
    <Sheet>
      <Empty title="There is no page here">
        <ButtonLink to="/" variant="secondary">
          All runs
        </ButtonLink>
      </Empty>
    </Sheet>
  );
}
