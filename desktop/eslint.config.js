import tseslint from 'typescript-eslint';
export default tseslint.config({ignores:['dist/**','node_modules/**','src-tauri/**']},...tseslint.configs.recommended,{rules:{'@typescript-eslint/no-unused-vars':['error',{argsIgnorePattern:'^_',varsIgnorePattern:'^_'}]}});
