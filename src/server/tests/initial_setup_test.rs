use lib::connection::connect_and_get_cert;
use rustls::pki_types::pem::PemObject as _;
use tonic::transport::CertificateDer;

use crate::tests::create_test_server;

#[tokio::test]
async fn connect_and_retrieve_key() {
    let server = create_test_server().await.unwrap();
    let server_cert = server.identity.cert.into_inner();
    let server_cert = CertificateDer::from_pem_slice(&server_cert).expect("Could not read certificate");

    let rec_cert = connect_and_get_cert(&server.addr.into()).await.unwrap();

    assert_eq!(&*rec_cert, server_cert.as_ref())
}
