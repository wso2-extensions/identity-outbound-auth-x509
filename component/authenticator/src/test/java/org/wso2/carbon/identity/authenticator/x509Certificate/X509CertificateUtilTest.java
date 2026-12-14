/*
 *  Copyright (c) 2022-2025, WSO2 LLC. (http://www.wso2.com).
 *
 *  WSO2 LLC. licenses this file to you under the Apache License,
 *  Version 2.0 (the "License"); you may not use this file except
 *  in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing,
 *  software distributed under the License is distributed on an
 *  "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 *  KIND, either express or implied.  See the License for the
 *  specific language governing permissions and limitations
 *  under the License.
 *
 */

package org.wso2.carbon.identity.authenticator.x509Certificate;

import org.mockito.Mock;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;
import org.mockito.MockitoAnnotations;
import org.testng.Assert;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.identity.application.authentication.framework.config.builder.FileBasedConfigurationBuilder;
import org.wso2.carbon.identity.application.authentication.framework.config.model.AuthenticatorConfig;
import org.wso2.carbon.identity.application.authentication.framework.context.AuthenticationContext;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.x509Certificate.validation.service.RevocationValidationManagerImpl;
import org.wso2.carbon.user.api.UserRealm;
import org.wso2.carbon.user.core.common.AbstractUserStoreManager;
import org.wso2.carbon.user.core.service.RealmService;

import javax.xml.bind.DatatypeConverter;
import java.io.ByteArrayInputStream;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.Map;

import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.fail;

public class X509CertificateUtilTest {

    private static final String CERT_WITH_ONE_CN_NO_AlTERNATIVE_NAMES =
            "MIIDhDCCAmwCCQCbjLuYujEEOjANBgkqhkiG9w0BAQsFADCBgjELMAkGA1UEBhMC\n"
                    + "U0wxEDAOBgNVBAgMB1dlc3Rlcm4xETAPBgNVBAcMCFRhbmdhbGxlMQ0wCwYDVQQK\n"
                    + "DARXU28yMQswCQYDVQQLDAJRQTEPMA0GA1UEAwwGd3NvMmlzMSEwHwYJKoZIhvcN\n"
                    + "AQkBFhJidWRkaGltYXVAd3NvMi5jb20wIBcNMTkwNTE1MTMzOTMwWhgPMjExOTA0\n"
                    + "MjExMzM5MzBaMIGCMQswCQYDVQQGEwJTTDEQMA4GA1UECAwHV2VzdGVybjERMA8G\n"
                    + "A1UEBwwIVGFuZ2FsbGUxDTALBgNVBAoMBFdTbzIxCzAJBgNVBAsMAlFBMQ8wDQYD\n"
                    + "VQQDDAZ3c28yaXMxITAfBgkqhkiG9w0BCQEWEmJ1ZGRoaW1hdUB3c28yLmNvbTCC\n"
                    + "ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAL/qkwNCSehYeaUQSg+1Jr7J\n"
                    + "U+r60DZnhak0hSUCvMesY1l8JfXjp/Ml9pjndD8XU1QOqnSZXLKPIpC55vXTPAfi\n"
                    + "TIOgbeDDw6X+mnkE1XSzuwuru/9vdoGMIx4uF0SJhy1Bt1ZwmnKarwlQY0BNeDOg\n"
                    + "LEgAKofsZdWQ3XrSPCohXej193+t9VlX+/67oqpm/t9Q4F71wBSj02iqEw2Wsmze\n"
                    + "VrbFhliBko+WA5hk6/l5rmtPyl62+fSwV/1Xt7bylqbHuYeXzVJPsgMQTgg6WOsi\n"
                    + "P7/51DnbWN7LBbvqszCRl0zWNn6DrHVgxhNX09jZB14+PLe84uviy52rZb9M+SsC\n"
                    + "AwEAATANBgkqhkiG9w0BAQsFAAOCAQEABasjO16I3cNrTmvd2TFzRdSXWg9G2kMa\n"
                    + "8USm1U1BadnkaDTeKUK53yTndmAizlYUHqQHWJws+tZNWX2oyXP7caps64VL4Ojb\n"
                    + "L3iOq3zZvAz7Fehdk84lhgZl+gX8BX+EnLDdv+/ImuHBwsYWN2ibKuzsKZP/fbDT\n"
                    + "y0Q5NlOHiTTJ/njdDU7FIsz2m3Y3C/KFAoQvCmCjSJL1xRiaRgfNl6vlkr99eXqs\n"
                    + "mv4JKSOXDgc9r0SbEsE1UBL/ShEaFZJPGv7afom+tGfyGoTUspWp5RkiCAi0z0Ie\n"
                    + "+gBGPDN+2G5+JD9UgcyjscttPDVR6C/Bkf11RA2FCjO5VmRKGoFRRg==";

    private static final String PRESENTED_CERTIFICATE =
            "MIICnjCCAYYCAhABMA0GCSqGSIb3DQEBCwUAMBcxFTATBgNVBAMMDFRlc3QgUm"
                    + "9vdCBDQTAgFw0yNjEyMTQwNjQ2NDJaGA8yMTI2MTEyMDA2NDY0MlowEDEOMAwGA1"
                    + "UEAwwFYWRtaW4wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCWrJuHdJ"
                    + "3SuVfI+sKmt0mR6nImaQTqxrRwDctxWc29nzYc2iu32LJxMvrF7+a7QKnue5yaVa"
                    + "1z93foR3SQbXb0QHqZRN42w1FbMNu3wr+IR6opxwt+KtEBc3voCskRVzrsC92ndu"
                    + "T+VuUieTg78ZE4XPNlKiYURbiQWbYqXb7h7/Zq3tngTRNTa4+wxqm5NLnkm1dhNG"
                    + "qcCfmCSSMlTjDiQe7rFfhT383Hd67VfK+YxKC6uvNqGtcbOuyt1Lkt6XICCfAvPh"
                    + "vqnK7+UgoIG1x+fbnlUxjUamSfvstcbre5yelMqjvLj099rmEJrhhkKqtSn0hfbG"
                    + "Vb71InIRg0mzBRAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAEZ0Ve7TunI94XVCzt"
                    + "g4cU9iOo10lD+0pTDtIyM0BXvLPpb63JgsK4XaZVVJMOmeuCkvfh31Kvza37O7eH"
                    + "3EojmDhW/NgqLPmrt+9EPgIQC8IKskTpq3xce9mNfue5c+I0VvfvKTIGDx8LJYk7"
                    + "uDBj6T2vzSwTzb8B8mW6z4j8skmaGWg4GNje5/vfl29eKbDn6wj0+Y8fyGRLIiDY"
                    + "1fhe8EO0+YkzVziKTEkRfTxo2qDCGVPzcxwpXGuSkQQHBxZw4E002VFOIvioNK+g"
                    + "yFeah8W9iEf/Y51SDi5uLN9ldkDSliQmN2DFBcjNmWZuWRtD3Cr58SzF4OGcCwVk"
                    + "pfYh4=";
    private static final String OTHER_CERTIFICATE =
            "MIICnjCCAYYCAiABMA0GCSqGSIb3DQEBCwUAMBcxFTATBgNVBAMMDFRlc3QgUm"
                    + "9vdCBDQTAgFw0yNjEyMTQwNjQ2NDJaGA8yMTI2MTEyMDA2NDY0MlowEDEOMAwGA1"
                    + "UEAwwFYWRtaW4wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDlC2jJ4H"
                    + "Rx2ms5mW+2Sv+7w1CKOBTlkXAD69vpvc8Yx2WsTq+cTnO4VC4K7ouzNJLpklsIgL"
                    + "lJA8adr4k9VvJfmGouxH0i8LSbWMbflUoPZ+0An30ACVuc/S++Fgfu+KBJnxGD/5"
                    + "FawVvvP5TNY/FUJSeCJFdYfdgcMznXFxchqVpmPyxVtoI2jDEBITHf+kc1u+irmg"
                    + "7uSgUU19VGR1C2YKM6b2Y/Sn86O16CiUW2hSbKmtKbzWt4m1+/Oh+L2QF678IWEw"
                    + "BWNi7U14gmmfV9Q3XBFZE8ADi/0YYqMim5WX38N7MUJscqfn1uwwcpS2O45iatS/"
                    + "Zmfp8Tmz+Wo59HAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAD4XjjiM4aIw7VKsJF"
                    + "NFCNQ65ewShsVn5dPBJumfY29Zc3OV9vSwxFpT6k/8Ci3W4nymNaxV3BSyjtRG5K"
                    + "R3NHOXNS1gUq9EO9YjaClzyYCvlZ6CcOivaw8RWySdrSSMkif8ZdeCrAb6iN7IG7"
                    + "XCQk7L5Hn1lUeSY/aB4AuQal+8D5MezdUQ2F0bUSPMw99ao9Vkkve9VtY9RFJ49e"
                    + "FlHdSf4kC0mdfYHcyhUTw/KPuFw0aR91OYAN62njtGayNA51BqqA8Z410VxtQy/g"
                    + "O4jo93cp15HfN/uw1BzuNcxgAGavteAr1Xu/9rGdAtVwwXDiqAV5JhI6+02BaiUE"
                    + "pGl9M=";
    private static final String USER_NAME = "user1";

    @Mock
    private FileBasedConfigurationBuilder fileBasedConfigurationBuilder;
    @Mock
    private RealmService realmService;
    @Mock
    private UserRealm userRealm;
    @Mock
    private AbstractUserStoreManager userStoreManager;
    @Mock
    private RevocationValidationManagerImpl revocationValidationManagerImpl;

    private MockedStatic<FileBasedConfigurationBuilder> fileBasedConfigurationBuilderMock;
    private MockedStatic<IdentityTenantUtil> identityTenantUtilMock;
    private MockedStatic<X509CertificateDataHolder> dataHolderMock;
    private MockedConstruction<RevocationValidationManagerImpl> revocationValidationManagerMock;

    @BeforeMethod
    public void setUp() {

        MockitoAnnotations.openMocks(this);
        fileBasedConfigurationBuilderMock = mockStatic(FileBasedConfigurationBuilder.class);
        identityTenantUtilMock = mockStatic(IdentityTenantUtil.class);
        dataHolderMock = mockStatic(X509CertificateDataHolder.class);
    }

    @AfterMethod
    public void tearDown() {

        fileBasedConfigurationBuilderMock.close();
        identityTenantUtilMock.close();
        dataHolderMock.close();
        revocationValidationManagerMock.close();
    }

    @Test(dataProvider = "x509CertificateUtilDataProvider")
    public void testValidateCertificate(String searchAllUserStores, String[] userList, boolean isUserExistsInStore,
                                        boolean expectedResult, boolean isExceptionExpected,
                                        String expectedExceptionMessage) throws Exception {

        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) factory
                .generateCertificate(new ByteArrayInputStream(DatatypeConverter.parseBase64Binary(
                        CERT_WITH_ONE_CN_NO_AlTERNATIVE_NAMES)));
        byte[] data;
        data = cert.getEncoded();

        AuthenticatorConfig authenticatorConfig = new AuthenticatorConfig();
        Map<String, String> parameterMap = new HashMap<>();
        parameterMap.put(X509CertificateConstants.USERNAME, "CN");
        parameterMap.put(X509CertificateConstants.SEARCH_ALL_USERSTORES, searchAllUserStores);
        authenticatorConfig.setParameterMap(parameterMap);

        fileBasedConfigurationBuilderMock.when(FileBasedConfigurationBuilder::getInstance)
                .thenReturn(fileBasedConfigurationBuilder);
        when(fileBasedConfigurationBuilder.getAuthenticatorBean(X509CertificateConstants.AUTHENTICATOR_NAME))
                .thenReturn(authenticatorConfig);

        identityTenantUtilMock.when(() -> IdentityTenantUtil.getTenantId(anyString())).thenReturn(1);

        X509CertificateDataHolder mockDataHolder = mock(X509CertificateDataHolder.class);
        dataHolderMock.when(X509CertificateDataHolder::getInstance).thenReturn(mockDataHolder);
        when(mockDataHolder.getRealmService()).thenReturn(realmService);
        when(realmService.getTenantUserRealm(1)).thenReturn(userRealm);

        AbstractUserStoreManager mockUserStoreManager = mock(AbstractUserStoreManager.class);
        when(userRealm.getUserStoreManager()).thenReturn(mockUserStoreManager);

        when(mockUserStoreManager.listUsers(anyString(), anyInt())).thenReturn(userList);
        when(mockUserStoreManager.isExistingUser(anyString())).thenReturn(isUserExistsInStore);

        revocationValidationManagerMock = mockConstruction(RevocationValidationManagerImpl.class);

        if (!isExceptionExpected) {
            boolean result =
                    X509CertificateUtil.validateCertificate("user1", new AuthenticationContext(), data,
                            false);
            Assert.assertEquals(result, expectedResult);
        } else {
            try {
                boolean result =
                        X509CertificateUtil.validateCertificate("user1", new AuthenticationContext(), data,
                                false);
                fail("expected exception to be thrown but nothing was thrown");
            } catch (Exception e) {
                Assert.assertEquals(e.getMessage(), expectedExceptionMessage);
            }
        }
    }

    @DataProvider(name = "x509CertificateUtilDataProvider")
    public Object[][] provideTestData() {

        String[] listUsers1 = new String[1];
        listUsers1[0] = "user1";

        return new Object[][]{
                {
                    "true", listUsers1, true, true, false, ""
                },
                {
                    "false", listUsers1, true, true, false, ""
                },
                {
                    "false", listUsers1, false, true, true, " Unable to find X509 Certificate's user in user store. "
                },
        };
    }

    /**
     * An unreadable certificate claim must skip the binding check, not fail a login that would
     * otherwise succeed.
     */
    @Test
    public void testValidateCertificateWhenEnrolledCertificateClaimIsNotReadable() throws Exception {

        AbstractUserStoreManager userStoreManager = setUpUserStoreForBindingCheck();
        when(userStoreManager.getUserClaimValues(eq(USER_NAME),
                eq(new String[]{X509CertificateConstants.CLAIM_DIALECT_URI}), isNull()))
                .thenThrow(new org.wso2.carbon.user.core.UserStoreException(
                        "UserNotFound: Claim is not configured for the user store"));

        boolean result = X509CertificateUtil.validateCertificate(USER_NAME, new AuthenticationContext(),
                DatatypeConverter.parseBase64Binary(PRESENTED_CERTIFICATE), false);

        assertTrue(result, "An unreadable certificate claim must not fail the certificate validation.");
    }

    /**
     * A readable claim that doesn't match the presented certificate must be rejected.
     */
    @Test
    public void testValidateCertificateWhenPresentedCertificateDoesNotMatchTheEnrolledOne() throws Exception {

        AbstractUserStoreManager userStoreManager = setUpUserStoreForBindingCheck();
        setUpEnrolledCertificate(userStoreManager, OTHER_CERTIFICATE);

        boolean result = X509CertificateUtil.validateCertificate(USER_NAME, new AuthenticationContext(),
                DatatypeConverter.parseBase64Binary(PRESENTED_CERTIFICATE), false);

        assertFalse(result, "A certificate that is not the one enrolled for the user must be rejected.");
    }

    /**
     * The certificate claim is readable and the presented certificate is exactly the certificate enrolled
     * for the user, so the binding holds and the validation succeeds.
     */
    @Test
    public void testValidateCertificateWhenPresentedCertificateMatchesTheEnrolledOne() throws Exception {

        AbstractUserStoreManager userStoreManager = setUpUserStoreForBindingCheck();
        setUpEnrolledCertificate(userStoreManager, PRESENTED_CERTIFICATE);

        boolean result = X509CertificateUtil.validateCertificate(USER_NAME, new AuthenticationContext(),
                DatatypeConverter.parseBase64Binary(PRESENTED_CERTIFICATE), false);

        assertTrue(result, "The certificate enrolled for the user must be accepted.");
    }

    /**
     * Set up an existing user with self registration off, so the binding check alone decides the outcome.
     *
     * @return the user store manager backing that user.
     */
    private AbstractUserStoreManager setUpUserStoreForBindingCheck() throws Exception {

        AuthenticatorConfig authenticatorConfig = new AuthenticatorConfig();
        Map<String, String> parameterMap = new HashMap<>();
        parameterMap.put(X509CertificateConstants.USERNAME, "CN");
        parameterMap.put(X509CertificateConstants.SEARCH_ALL_USERSTORES, "false");
        authenticatorConfig.setParameterMap(parameterMap);

        fileBasedConfigurationBuilderMock.when(FileBasedConfigurationBuilder::getInstance)
                .thenReturn(fileBasedConfigurationBuilder);
        when(fileBasedConfigurationBuilder.getAuthenticatorBean(X509CertificateConstants.AUTHENTICATOR_NAME))
                .thenReturn(authenticatorConfig);

        identityTenantUtilMock.when(() -> IdentityTenantUtil.getTenantId(anyString())).thenReturn(1);

        X509CertificateDataHolder mockDataHolder = mock(X509CertificateDataHolder.class);
        dataHolderMock.when(X509CertificateDataHolder::getInstance).thenReturn(mockDataHolder);
        when(mockDataHolder.getRealmService()).thenReturn(realmService);
        when(realmService.getTenantUserRealm(1)).thenReturn(userRealm);

        AbstractUserStoreManager mockUserStoreManager = mock(AbstractUserStoreManager.class);
        when(userRealm.getUserStoreManager()).thenReturn(mockUserStoreManager);
        when(mockUserStoreManager.isExistingUser(anyString())).thenReturn(true);

        revocationValidationManagerMock = mockConstruction(RevocationValidationManagerImpl.class);

        return mockUserStoreManager;
    }

    /**
     * Make the given certificate readable as the user's enrolled certificate claim.
     *
     * @param userStoreManager   the user store manager backing the user.
     * @param base64Certificate  the certificate to enrol, base64 encoded as the claim stores it.
     */
    private void setUpEnrolledCertificate(AbstractUserStoreManager userStoreManager, String base64Certificate)
            throws Exception {

        Map<String, String> claimValues = new HashMap<>();
        claimValues.put(X509CertificateConstants.CLAIM_DIALECT_URI, base64Certificate);
        when(userStoreManager.getUserClaimValues(eq(USER_NAME),
                eq(new String[]{X509CertificateConstants.CLAIM_DIALECT_URI}), isNull())).thenReturn(claimValues);
    }
}
