mod marshal;

use proc_macro::TokenStream;

#[proc_macro_derive(Marshal, attributes(marshal))]
pub fn marshal(input: TokenStream) -> TokenStream {
    marshal::marshal(input)
}
