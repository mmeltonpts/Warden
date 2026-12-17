// Global stylesheets are imported only for their side effect (`import './globals.css'` in the root layout).
// TypeScript 6 checks that every side-effect import resolves (noUncheckedSideEffectImports), and Next 15's own
// types declare only '*.module.css'. Declaring plain CSS here keeps that check on for everything else.
declare module '*.css';
