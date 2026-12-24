/** Look of every text field and select. 16 px on touch screens, so that iOS
 *  does not zoom into a focused field. */
const SHARED =
  'w-full rounded-md border border-input bg-card px-3 text-sm text-foreground focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:bg-muted disabled:text-muted-foreground pointer-coarse:text-base'

export const FIELD = `h-9 ${SHARED} pointer-coarse:min-h-11`
/** Multi-line fields: the height comes from the rows attribute. */
export const AREA = `py-2 ${SHARED}`
