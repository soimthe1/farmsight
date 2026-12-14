import { useRef } from 'react'
import type { MouseEvent } from 'react'

/**
 * Close a drawer on a click on its backdrop - and only on a real one.
 *
 * A plain onClick on the backdrop also fired when somebody started selecting
 * text inside the drawer and released the mouse a little past its edge: the
 * browser sends `click` to the nearest common ancestor, which is the backdrop,
 * and the drawer vanished mid-selection with whatever was typed in it. Both
 * ends of the click must land on the backdrop, and an active text selection
 * never counts as a click.
 */
export function useBackdropClose(onClose: () => void) {
  const pressedOnBackdrop = useRef(false)
  return {
    onMouseDown: (e: MouseEvent) => { pressedOnBackdrop.current = e.target === e.currentTarget },
    onClick: (e: MouseEvent) => {
      const pressed = pressedOnBackdrop.current
      pressedOnBackdrop.current = false
      if (!pressed || e.target !== e.currentTarget) return
      if (window.getSelection()?.toString()) return
      onClose()
    }
  }
}
