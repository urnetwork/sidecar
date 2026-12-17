// Follow a focused disclosure to its first step when the pane changes layouts.
(() => {
  function followDeclaredStepsFocus() {
    const section = document.querySelector('.program-share-work');
    const ordered = section?.querySelector('.program-share-work__list--wide');
    const compact = section?.querySelector('.program-share-work__compact');
    if (!ordered || !compact || !window.ResizeObserver) return;

    const wideRows = new Map(Array.from(ordered.children, row => [row.value, row]));
    const compactVisible = () => getComputedStyle(compact).display !== 'none';
    let wasCompact = compactVisible();
    let focusedGroup = null;

    function rememberFocus(target) {
      if (target instanceof HTMLElement && target.matches('summary') && compact.contains(target)) {
        const firstRow = target.parentElement.querySelector('li');
        const wideRow = wideRows.get(firstRow?.value);
        focusedGroup = wideRow ? {summary: target, wideRow} : null;
      } else if (target !== focusedGroup?.wideRow && target !== document.body) {
        focusedGroup = null;
      }
    }
    rememberFocus(document.activeElement);
    document.addEventListener('focusin', ({target}) => rememberFocus(target));
    document.addEventListener('pointerdown', ({target}) => {
      if (focusedGroup && !focusedGroup.summary.contains(target) && !focusedGroup.wideRow.contains(target)) {
        focusedGroup = null;
      }
    });
    window.addEventListener('blur', () => { focusedGroup = null; });

    const observer = new ResizeObserver(() => {
      const isCompact = compactVisible();
      if (isCompact === wasCompact) return;
      wasCompact = isCompact;
      if (!focusedGroup) return;

      const {summary, wideRow} = focusedGroup;
      const hidden = isCompact ? wideRow : summary;
      const visible = isCompact ? summary : wideRow;
      const active = document.activeElement;
      if (active === hidden || active === document.body) visible.focus();
    });
    observer.observe(section);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', followDeclaredStepsFocus, {once: true});
  } else {
    followDeclaredStepsFocus();
  }
})();
