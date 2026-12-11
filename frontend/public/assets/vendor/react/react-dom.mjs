const REACT_PORTAL_TYPE = Symbol.for('react.portal');
export function createPortal(children, container, key = null) {
  if (!container || (container.nodeType !== 1 && container.nodeType !== 9 && container.nodeType !== 11)) {
    throw new Error('Target container is not a DOM element.');
  }
  return {
    $$typeof: REACT_PORTAL_TYPE,
    key: key == null ? null : String(key),
    children,
    containerInfo: container,
    implementation: null,
  };
}
